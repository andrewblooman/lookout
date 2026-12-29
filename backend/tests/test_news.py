import unittest

from app.models import Actor
from app.services.ingest import news_rss
from app.services.ingest.fetch import BadResponse
from app.services.news_actors import name_index
from app.services.text import plain_text

FEED = "https://www.bleepingcomputer.com/feed/"


def rss(*items, prolog=""):
    body = "".join(f"<item><title>{t}</title><link>{link}</link><description>{d}</description></item>"
                   for t, link, d in items)
    return f'<?xml version="1.0"?>{prolog}<rss version="2.0"><channel><title>x</title>{body}</channel></rss>'.encode()


class NewsTests(unittest.TestCase):
    def setUp(self):
        actor = Actor(name="APT28", aliases=["Fancy Bear"])
        self.index = name_index([actor], ["Cobalt Strike"])

    def parse(self, body, url=FEED):
        return news_rss.parse_articles(body, url, "Test", self.index)

    def test_declarations_are_refused(self):
        for prolog in ('<!DOCTYPE rss [<!ENTITY x "y">]>', '<!doctype rss SYSTEM "file:///etc/passwd">',
                       '<!ENTITY lol "lol">'):
            with self.assertRaises(BadResponse, msg=prolog):
                self.parse(rss(("t", "https://www.bleepingcomputer.com/a", "d"), prolog=prolog))

    def test_summary_is_plain_text(self):
        description = ("&lt;p&gt;Fancy Bear &lt;b&gt;used&lt;/b&gt; CVE-2024-3094&lt;script&gt;alert(1)&lt;/script&gt;"
                       "&lt;img src=x onerror=alert(2)&gt;&lt;/p&gt;")
        article = self.parse(rss(("A &amp;lt;i&amp;gt;title", "https://www.bleepingcomputer.com/a", description)))[0]
        self.assertEqual(article["summary"], "Fancy Bear used CVE-2024-3094")
        self.assertNotIn("<", article["title"])
        self.assertEqual(article["extracted_cves"], ["CVE-2024-3094"])
        self.assertEqual(article["extracted_actors"], ["APT28"])  # matched through news_actors

    def test_only_https_links_on_the_publisher_site(self):
        articles = self.parse(rss(
            ("ok", "https://www.bleepingcomputer.com/news/a/", "d"),
            ("http", "http://www.bleepingcomputer.com/news/b/", "d"),
            ("elsewhere", "https://evil.example-bad.net/phish", "d"),
            ("script", "javascript:alert(1)", "d"),
            ("lookalike", "https://bleepingcomputer.com.evil.example-bad.net/", "d"),
        ))
        urls = [a["url"] for a in articles]
        self.assertEqual(urls[0], "https://www.bleepingcomputer.com/news/a/")
        for url in urls[1:]:
            self.assertTrue(url.startswith("urn:lookout:article:"), url)
        self.assertEqual(len(set(urls)), 5)
        # Feedburner serves The Hacker News, whose articles live on thehackernews.com.
        thn = self.parse(rss(("t", "https://thehackernews.com/2026/12/x.html", "d")),
                         url="https://feeds.feedburner.com/TheHackersNews")[0]
        self.assertEqual(thn["url"], "https://thehackernews.com/2026/12/x.html")

    def test_actor_list_is_gone(self):
        self.assertFalse(hasattr(news_rss, "_ACTOR_KEYWORDS"))
        self.assertFalse(self.parse(rss(("Lazarus returns", "https://www.bleepingcomputer.com/a", "d")))[0]["extracted_actors"])

    def test_plain_text(self):
        self.assertEqual(plain_text("<style>p{}</style><p>a&nbsp;b</p><!-- c -->"), "a b")
        self.assertEqual(plain_text("x" * 50, 10), "x" * 10)
