"""Finds local actors named in stored news. A mention is a lead, never attribution."""
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.models import Actor, Malware, NewsArticle
from app.services.text import plain_text

_WORDS = re.compile(r"[^\W_]+")
_LONGEST = 5


def name_index(actors, malware=()):
    """Map each name to one actor and the spellings that count as a match.

    Longer malware names are reserved, so Cobalt Strike is not read as Cobalt.
    """
    owners, aliased, spellings = {}, defaultdict(set), defaultdict(set)
    for actor in actors:
        for n, name in enumerate([actor.name, *(actor.aliases or [])]):
            words = _WORDS.findall(name)
            key = "".join(words).casefold()
            if len(key) < 4 or len(words) > _LONGEST or key.isdigit():
                continue
            if n == 0:
                owners.setdefault(key, actor)
            aliased[key].add(actor)
            # Many names are ordinary words, so a single word must match as published.
            plain = len(words) == 1 and words[0].isalpha()
            if plain and len(key) < 5:
                continue
            spellings[key].add(words[0] if plain else None)
    for key, found in aliased.items():
        if len(found) == 1:
            owners.setdefault(key, next(iter(found)))
    reserved = ("".join(words).casefold() for words in map(_WORDS.findall, malware) if len(words) > 1)
    return {key: (None, {None}) for key in reserved} | {
        key: (actor, spellings[key]) for key, actor in owners.items() if spellings[key]}


def find_actors(text, index):
    words = _WORDS.findall(plain_text(text))
    found, start = set(), 0
    while start < len(words):
        for size in range(min(_LONGEST, len(words) - start), 0, -1):
            entry = index.get("".join(words[start:start + size]).casefold())
            if entry and (None in entry[1] or (size == 1 and words[start] in entry[1])):
                if entry[0]:
                    found.add(entry[0])
                start += size - 1
                break
        start += 1
    return found


async def recent_mentions(db, days):
    """Actors named in recent news with their articles, newest first."""
    now = datetime.now(timezone.utc)
    articles = (await db.scalars(
        select(NewsArticle).where(NewsArticle.published_at.between(now - timedelta(days=days), now))
        .order_by(NewsArticle.published_at.desc()))).all()
    if not articles:
        return {}
    index = name_index((await db.scalars(select(Actor).order_by(Actor.id))).all(),
                       (await db.scalars(select(Malware.name))).all())
    mentions = defaultdict(list)
    for article in articles:
        for actor in find_actors(f"{article.title} . {article.summary or ''}", index):
            mentions[actor].append(article)
    return mentions
