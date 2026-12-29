"""Plain text from untrusted markup."""
import html
import re
from html.parser import HTMLParser

_SPACE = re.compile(r"\s+")
_SKIP = {"script", "style", "noscript", "template", "iframe", "object", "svg"}


class _Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.skipping = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in _SKIP:
            self.skipping += 1
        self.parts.append(" ")

    def handle_endtag(self, tag):
        if tag in _SKIP and self.skipping:
            self.skipping -= 1
        self.parts.append(" ")

    def handle_data(self, data):
        if not self.skipping:
            self.parts.append(data)


def plain_text(markup: str, limit: int | None = None) -> str:
    """Visible text only: tags, scripts, styles and comments removed, entities decoded, whitespace collapsed."""
    parser = _Text()
    parser.feed(markup or "")
    parser.close()
    text = _SPACE.sub(" ", html.unescape("".join(parser.parts))).strip()
    # Markup that was itself escaped (&lt;b&gt;) decodes to tags; drop those too.
    if "<" in text:
        text = _SPACE.sub(" ", re.sub(r"<[^>]{0,200}>", " ", text)).strip()
    return text[:limit] if limit else text
