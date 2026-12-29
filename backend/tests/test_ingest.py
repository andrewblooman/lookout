import json
import os
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.scheduler import feed_due
from app.db.session import engine
from app.models import Actor, Campaign, EntityEvidence, IOC, Malware, Relationship
from app.services.ingest import alienvault, context, crowdstrike, malpedia, stix_generic, urlhaus_csv
from app.services.lifecycle import merge_sightings, parse_timestamp, store_indicators
from app.services import net
from app.services.relevance import matched

from support import with_warninglists

NOW = datetime.now(timezone.utc)
_Client = httpx.AsyncClient
# Connector tests run against canned responses. Every host resolves to a public address.
_dns = patch.object(net, "resolve", AsyncMock(return_value=[ip_address("93.184.216.34")]))


def setUpModule():
    _dns.start()


def tearDownModule():
    _dns.stop()


def ago(**kwargs):
    return NOW - timedelta(**kwargs)


class SchedulerTests(unittest.TestCase):
    def test_matching_tick_is_not_skipped(self):
        tick = NOW + timedelta(hours=6)
        feed = SimpleNamespace(poll_interval_hours=6, last_ingested_at=NOW + timedelta(minutes=1))
        with patch("app.core.config.settings.ingest_interval_hours", 6):
            self.assertTrue(feed_due(feed, tick, NOW + timedelta(seconds=5)))
            feed.poll_interval_hours = 24
            self.assertFalse(feed_due(feed, NOW + timedelta(hours=18)))
            self.assertTrue(feed_due(feed, NOW + timedelta(hours=24)))


class SightingTests(unittest.TestCase):
    def test_parse_timestamp(self):
        expected = datetime(2024, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        for value in ["2024-01-02 03:04:05", "2024-01-02 03:04:05 UTC", "2024-01-02T03:04:05Z"]:
            self.assertEqual(parse_timestamp(value), expected)
        for value in [None, "", "None"]:
            self.assertIsNone(parse_timestamp(value))

    def test_merge_ignores_input_order(self):
        old = dict(type="ip", value="1.1.1.1", confidence=10, first_seen=ago(days=90), last_seen=ago(days=60))
        new = dict(type="ip", value="1.1.1.1", confidence=90, first_seen=ago(days=1))
        for rows in ([old, new], [new, old]):
            row = merge_sightings(rows)["ip", "1.1.1.1"]
            self.assertEqual((row["confidence"], row["first_seen"], row["last_seen"]),
                             (90, ago(days=90), ago(days=1)))

    def test_label_with_brackets(self):
        label = "Business email compromise (BEC)"
        self.assertEqual({name for name, _ in matched([label + " | BEC"], "A BEC case")}, {label})

    def test_stix_dates(self):
        first = ago(days=400)
        obj = {"valid_from": first.isoformat()}
        self.assertEqual(stix_generic._sighting_dates(obj, NOW), (first, NOW))
        obj["valid_until"] = ago(days=100).isoformat()
        self.assertEqual(stix_generic._sighting_dates(obj, NOW), (first, first))


class ConnectorTests(unittest.IsolatedAsyncioTestCase):
    async def run_feed(self, module, run, body):
        """Run a connector against a canned response and return the rows it stores."""
        rows = []

        async def store(_, batch):
            rows.extend(batch)
            return len(batch)

        transport = httpx.MockTransport(lambda _: httpx.Response(200, text=body))
        with (patch.object(httpx, "AsyncClient", lambda **_: _Client(transport=transport)),
              patch.object(module, "store_indicators", store),
              patch.object(module, "AsyncSessionLocal", return_value=AsyncMock())):
            await run()
        return {r["value"]: r for r in rows}

    async def test_otx_uses_indicator_date(self):
        body = json.dumps({"results": [{"TLP": "white", "modified": "2026-01-01T00:00:00", "indicators": [
            {"type": "IPv4", "indicator": "1.1.1.1", "created": "2019-05-01T00:00:00"},
            {"type": "IPv4", "indicator": "8.8.8.8"}]}]})
        rows = await self.run_feed(
            alienvault, lambda: alienvault.run_alienvault_ingest("https://otx.alienvault.com", token="x"), body)
        self.assertEqual(rows["1.1.1.1"]["last_seen"].year, 2019)
        self.assertEqual(rows["8.8.8.8"]["last_seen"].year, 2026)

    async def test_urlhaus_offline_is_not_a_new_sighting(self):
        body = ('"1","2020-01-01 00:00:00","http://a.invalid","offline","2020-02-01 00:00:00","t","x","l","r"\n'
                '"2","2020-01-01 00:00:00","http://b.invalid","offline","","t","x","l","r"\n'
                '"3","2020-01-01 00:00:00","http://c.invalid","online","","t","x","l","r"\n')
        rows = await self.run_feed(urlhaus_csv, lambda: urlhaus_csv.run_urlhaus_csv_ingest(urlhaus_csv.EXPORT, token="k"), body)
        self.assertEqual(rows["http://a.invalid"]["last_seen"].month, 2)
        self.assertEqual(rows["http://b.invalid"]["last_seen"].month, 1)
        self.assertGreaterEqual(rows["http://c.invalid"]["last_seen"], NOW)

    async def test_osv_continues_after_failure(self):
        ids = ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"]
        lookup = AsyncMock(side_effect=[httpx.ReadTimeout("slow"), ValueError("bad"), None])
        session = AsyncMock()
        session.__aenter__.return_value.scalars.return_value = ids
        with (patch.object(context, "lookup_osv", lookup),
              patch.object(context, "AsyncSessionLocal", return_value=session),
              self.assertRaisesRegex(ValueError, "2 of 3 .*0001, CVE-2024-0002")):
            await context.run_osv(context.OSV)
        self.assertEqual(lookup.await_count, 3)

    async def test_malpedia_waits_when_rate_limited(self):
        replies = [httpx.Response(429, headers={"Retry-After": "3"}), httpx.Response(200, json={"A": {}})]
        with patch("app.services.ingest.fetch.asyncio.sleep", AsyncMock()) as sleep:
            async with _Client(transport=httpx.MockTransport(lambda _: replies.pop(0))) as client:
                self.assertEqual(await malpedia._get(client, "https://x.invalid"), {"A": {}})
            sleep.assert_awaited_once_with(3)
            for reply in (httpx.Response(429), httpx.Response(200, json={})):
                async with _Client(transport=httpx.MockTransport(lambda _: reply)) as client:
                    with self.assertRaises((httpx.HTTPStatusError, ValueError)):
                        await malpedia._get(client, "https://x.invalid")

    def test_crowdstrike_pages(self):
        base = "https://x.invalid/adversaries/"
        item = ('<li class="adversary-item" data-target-countries="[&#34;us&#34;]" data-target-industries="[&#34;'
                'media-2&#34;]" data-modal-path="{}fancy-bear/a.modal/">\n <button>Fancy Bear</button></li>')
        page = item.format(base) + item.format("https://elsewhere.invalid/")
        rows = crowdstrike.parse_index(page, base)
        self.assertEqual([(r["name"], r["url"], r["countries"], r["sectors"]) for r in rows],
                         [("Fancy Bear", base + "fancy-bear/", ["United States"], ["Media"])])
        panel = crowdstrike.parse_panel('<p id="actorDescription">A &amp; B</p><p id="adversaryIdentifiers">X, Y</p>')
        self.assertEqual((panel["description"], panel["aliases"]), ("A & B", ["X", "Y"]))
        for parse in (lambda: crowdstrike.parse_index("", base), lambda: crowdstrike.parse_panel("")):
            with self.assertRaises(ValueError):
                parse()
        self.assertEqual(crowdstrike._origin("Russian Federation, Eastern Europe, Europe"), "Russia")
        self.assertIsNone(crowdstrike._origin("China, North Korea, Asia"))

    def test_news_names(self):
        from app.services.news_actors import find_actors, name_index
        kingdom, bear, group = (Actor(name=n, aliases=a) for n, a in (
            ("KINGDOM", []), ("APT28", ["FANCY BEAR", "Shared Name"]), ("Lazarus Group", ["Lazarus", "Shared Name"])))
        cobalt = Actor(name="Cobalt Group", aliases=["Cobalt"])
        index = name_index([kingdom, bear, group, cobalt], ["Cobalt Strike"])
        for text, expected in (("The United Kingdom said", set()), ("KINGDOM claimed it", {kingdom}),
                               ("Fancy Bear and APT-28 attack", {bear}), ("Lazarus deploys", {group}),
                               ("a lazarus pit", set()),
                               ("drops Cobalt Strike", set()), ("Cobalt returns", {cobalt}), ("Shared Name strikes", set())):
            self.assertEqual(find_actors(text, index), expected, text)


@unittest.skipUnless(os.getenv("LOOKOUT_DB_TESTS"), "requires initialised PostgreSQL")
class DatabaseTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.conn = await engine.connect()
        self.transaction = await self.conn.begin()
        self.db = AsyncSession(bind=self.conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
        with_warninglists(self)

    async def asyncTearDown(self):
        await self.db.close()
        await self.transaction.rollback()
        await self.conn.close()
        await engine.dispose()

    async def test_older_provider_keeps_recent_observation(self):
        row = dict(type="domain", value=f"{uuid.uuid4()}.lookout-test.net", source="one", confidence=80)
        await store_indicators(self.db, [dict(row, first_seen=ago(days=1))])
        await store_indicators(self.db, [dict(row, source="two", first_seen=ago(days=900))])
        ioc = await self.db.scalar(select(IOC).where(IOC.value == row["value"]))
        self.assertEqual((ioc.first_seen, ioc.last_seen), (ago(days=900), ago(days=1)))

    async def test_attack_actors_are_undated(self):
        from app.services.geography import heatmap
        actors = [Actor(name=str(uuid.uuid4()), origin_country="Iceland", source=source, last_seen=ago(hours=1))
                  for source in ("mitre_attack", "analyst", None)]
        self.db.add_all(actors)
        await self.db.flush()
        points = (await heatmap(self.db, "actors", 7))["points"]
        ids = {e["id"] for p in points if p["country"] == "IS" for e in p["examples"]}
        self.assertEqual(ids & {a.id for a in actors}, {actors[1].id, actors[2].id})

    async def test_graph_preserves_metadata_and_types(self):
        from app.api.v1.graph import get_graph
        actor = Actor(name=str(uuid.uuid4()))
        self.db.add(actor)
        await self.db.flush()
        campaign = Campaign(name=str(uuid.uuid4()), actor_id=actor.id, target_sectors=["Test sector"],
                            start_date=NOW)
        self.db.add(campaign)
        await self.db.flush()
        self.db.add(Relationship(source_type="campaign", source_id=campaign.id, target_type="actor",
                                 target_id=actor.id, relationship_type="attributed_to", confidence=90))
        await self.db.flush()
        graph = await get_graph(q="", focus=actor.id, days=0, db=self.db)
        self.assertEqual([e.confidence for e in graph.edges], [90])
        overview = await get_graph(q="", focus=None, days=0, db=self.db)
        self.assertIn("targets", {e.type for e in overview.edges})
        self.assertLessEqual(len(overview.edges), 100)

    async def test_linked_campaign_indicators(self):
        from app.api.v1.evidence import evidence
        name = str(uuid.uuid4())
        campaign = Campaign(id=uuid.uuid4(), name=str(uuid.uuid4()))
        family = Malware(id=uuid.uuid4(), name=name, source="mitre_attack")
        self.db.add_all([campaign, family])
        await self.db.flush()
        ioc = IOC(type="domain", value=f"{name}.invalid", campaign_id=campaign.id, tags=[])
        self.db.add_all([ioc, EntityEvidence(entity_id=campaign.id, kind="campaign", details={
            "links": [{"id": str(family.id), "name": name, "kind": "malware"}]})])
        await self.db.flush()
        result = await evidence("malware", family.id, self.db)
        self.assertEqual([(i["id"], i["reason"]) for i in result["local_iocs"]], [(ioc.id, "Shared campaign")])

    async def test_stix_campaigns(self):
        from app.api.v1.campaigns import campaign_trend, list_campaigns, matching_campaigns
        from app.api.v1.graph import get_graph
        from app.services.ingest.stix_generic import import_campaigns
        tag = uuid.uuid4().hex
        known = Actor(name=f"Team {tag}", aliases=[], source="mitre_attack")
        self.db.add(known)
        await self.db.flush()
        objects = [
            dict(id="campaign--" + tag, type="campaign", name="First " + tag, created="2026-10-21T00:00:00.000Z",
                 description="A described campaign used to exercise the importer.", objective="Data exfiltration",
                 external_references=[{"source_name": "x", "url": "https://example.com/report"}]),
            dict(id="campaign--2" + tag, type="campaign", name="Second " + tag, created="2026-10-20T00:00:00.000Z"),
            dict(id="threat-actor--1", type="threat-actor", name=f"team{tag}"),
            dict(id="threat-actor--2", type="threat-actor", name="Unknown"),
            dict(id="malware--1", type="malware", name="Family " + tag),
            dict(id="tool--1", type="tool", name="netcat"),
            dict(id="attack-pattern--1", type="attack-pattern", name="Phishing"),
        ]
        for n, (src, dst) in enumerate([("campaign--" + tag, t) for t in (
                "threat-actor--1", "malware--1", "tool--1", "attack-pattern--1")] + [("campaign--2" + tag, "threat-actor--2")]):
            objects.append(dict(id=f"relationship--{n}", type="relationship", source_ref=src, target_ref=dst,
                                relationship_type="uses"))
        for name in ("First ", "Renamed "):
            objects[0]["name"] = name + tag
            self.assertEqual(await import_campaigns(self.db, objects, "test"), 2)
        query = dict(skip=0, limit=20, years=0, db=self.db)
        page = await list_campaigns(query=matching_campaigns(q=tag), include_sparse=False, **query)
        self.assertEqual((page.total, page.sparse), (1, 1))
        item = page.items[0]
        self.assertEqual((item.name, item.actor_id, item.actors, item.malware, item.technique_count),
                         ("Renamed " + tag, known.id, [known.name], ["Family " + tag], 1))
        self.assertEqual((await list_campaigns(query=matching_campaigns(q=tag), include_sparse=True, **query)).total, 2)
        self.assertEqual((await list_campaigns(query=matching_campaigns(q="Family " + tag, attributed=True), include_sparse=False, **query)).total, 1)
        graph = await get_graph(q="", focus=item.id, days=0, db=self.db)
        self.assertEqual({(e.type, e.evidence) for e in graph.edges},
                         {("attributed_to", "https://example.com/report"), ("uses", "https://example.com/report")})
        current, old = Campaign(name="Now " + tag, start_date=NOW), Campaign(name="Old " + tag, start_date=ago(days=800))
        for campaign in (current, old):
            campaign.description = "A described campaign used to check monthly counts."
        self.db.add_all([current, old])
        await self.db.flush()
        trend = await campaign_trend(months=2, include_sparse=False, query=matching_campaigns(q="Now " + tag), db=self.db)
        self.assertEqual([row.count for row in trend], [0, 1])
        trend = await campaign_trend(months=2, include_sparse=False, query=matching_campaigns(q="Old " + tag), db=self.db)
        self.assertEqual([row.count for row in trend], [0, 0])

    async def test_malpedia_actors(self):
        from app.api.v1.actors import list_actors
        from app.api.v1.evidence import evidence
        from app.api.v1.graph import get_graph
        from app.services.ingest.attack_evidence import import_attack_evidence
        tag = uuid.uuid4().hex
        code = "G" + tag
        text = "ATT&CK wrote this description of the group."
        group = Actor(name="Group " + tag, aliases=["Alias " + tag], description=text, mitre_group_id=code,
                      source="mitre_attack")
        self.db.add(group)
        await self.db.flush()
        actors = {
            "a": {"value": "alias-" + tag, "description": "Malpedia text", "meta": {
                "country": "PS", "synonyms": ["Extra " + tag], "refs": ["https://example.com/a", "ftp://x"]}},
            "b": {"value": "New " + tag, "description": "A described actor that only Malpedia publishes.", "meta": {}},
            "c": {"value": "Bare " + tag, "meta": {"refs": ["https://example.com/c"]}},
            "d": {"value": "Shared " + tag, "meta": {"synonyms": ["Group " + tag]}},
        }
        for key, data in actors.items():
            data["uuid"] = key + tag
        families = {"win.x": {"common_name": "Fam " + tag, "attribution": ["Extra " + tag], "alt_names": [],
                              "urls": ["https://example.com/f"], "updated": "2024-01-02"},
                    "win.y": {"common_name": "Other " + tag, "attribution": ["Nobody " + tag]}}
        for inserted in (3, 0):
            result = await malpedia.import_malpedia(self.db, actors, families)
            self.assertEqual((result["inserted"], result["families"], result["unattributed"]), (inserted, 1, 1))
        self.assertEqual((group.description, group.origin_country), (text, "Palestine, State of"))

        # A later ATT&CK import keeps what Malpedia added.
        group.aliases = ["Alias " + tag]
        await import_attack_evidence(self.db, {"objects": [dict(
            id="intrusion-set--1", type="intrusion-set", name=group.name,
            external_references=[{"source_name": "mitre-attack", "external_id": code,
                                  "url": "https://attack.mitre.org/x"}])]})
        await self.db.flush()
        self.assertIn("Extra " + tag, group.aliases)
        # An alias shared with another record does not break the earlier match.
        self.db.add(Actor(name="Rival " + tag, aliases=["Alias " + tag], source="wiz"))
        await self.db.flush()
        self.assertEqual((await malpedia.import_malpedia(self.db, actors, families))["inserted"], 0)
        profile = await evidence("actor", group.id, self.db)
        self.assertEqual([r["url"] for r in profile["references"]],
                         ["https://attack.mitre.org/x", "https://example.com/a"])
        self.assertEqual([r["name"] for r in profile["related"]], ["Fam " + tag])
        graph = await get_graph(q="", focus=group.id, days=0, db=self.db)
        self.assertEqual([(e.type, e.evidence) for e in graph.edges],
                         [("uses", malpedia._BASE + "/details/win.x")])

        async def names(sparse):
            page = await list_actors(skip=0, limit=20, country=None, motivation=None, q=tag, letter=None,
                                     include_sparse=sparse, db=self.db)
            return page.total, page.sparse, {a.name.split()[0] for a in page.items}
        self.assertEqual(await names(False), (2, 3, {"Group", "New"}))
        self.assertEqual(await names(True), (5, 3, {"Group", "New", "Bare", "Shared", "Rival"}))

    async def test_top_actors(self):
        from app.api.v1.actors import list_actors, top_actors
        from app.models import NewsArticle
        from app.services.ingest.attack_evidence import import_attack_evidence
        tag = uuid.uuid4().hex
        code = "G" + tag
        group, rival = (Actor(name=f"{n} {tag}", aliases=a, source="mitre_attack", mitre_group_id=c) for n, a, c in (
            ("Group", ["Other " + tag], code), ("Rival", [], None)))
        self.db.add_all([group, rival])
        await self.db.flush()

        def adversary(name, aliases):
            return dict(name=f"{name} {tag}", url=f"https://x.invalid/{name}/", aliases=[f"{a} {tag}" for a in aliases],
                        countries=["France"], sectors=["Media"], description="", origin="China, Asia",
                        objective="Intelligence Gathering", motivation="State-Sponsored")
        rows = [adversary("Bear", ["Group", "Other", "Extra"]), adversary("Panda", ["Rival", "Bear"])]
        rows[1]["aliases"] = [f"Bear {tag}"]
        for inserted in (1, 0):
            self.assertEqual((await crowdstrike.import_crowdstrike(self.db, [dict(r) for r in rows]))["inserted"], inserted)
        self.assertEqual((group.origin_country, group.motivation), ("China", "espionage"))
        self.db.add(NewsArticle(title=f"Rival {tag} strikes", url=f"https://x.invalid/{tag}", published_at=ago(days=1),
                                extracted_actors=[], extracted_cves=[], extracted_malware=[], tags=[]))
        await import_attack_evidence(self.db, {"objects": [dict(
            id="intrusion-set--1", type="intrusion-set", name=group.name,
            external_references=[{"source_name": "mitre-attack", "external_id": code}])]})
        await self.db.flush()
        self.assertIn("Extra " + tag, group.aliases)
        top = [a for a in (await top_actors(days=30, db=self.db)).items if tag in a.name]
        self.assertEqual([(a.name.split()[0], a.mentions, (a.crowdstrike_name or "-").split()[0]) for a in top],
                         [("Rival", 1, "-"), ("Group", 0, "Bear"), ("Panda", 0, "Panda")])
        page = await list_actors(skip=0, limit=20, country=None, motivation=None, q=tag, letter="p",
                                 include_sparse=True, db=self.db)
        self.assertEqual(([a.name for a in page.items], page.letters), (["Panda " + tag], {"G": 1, "P": 1, "R": 1}))

    async def test_numbered_apts(self):
        from app.api.v1.actors import numbered_apts
        base = int(uuid.uuid4().int % 10**8) * 10 + 10**9
        named, attack, other, own, noise = actors = [Actor(name=n, aliases=a, source=s) for n, a, s in (
            (f"APT{base}", [], "malpedia"), ("One", [f"APT-{base}"], "mitre_attack"),
            ("Two", [f"APT{base}", f"APT{base + 1}"], "mitre_attack"), (f"APT {base + 1}", [], "mitre_attack"),
            ("Three", [f"APT-C-{base}", f"APT{base}x"], "mitre_attack"))]
        self.db.add_all(actors)
        await self.db.flush()
        self.db.add(EntityEvidence(entity_id=attack.id, kind="actor",
                                   details={"crowdstrike": {"terms": [f"APT{base}"]}}))
        await self.db.flush()
        found = await numbered_apts(self.db)
        self.assertEqual({a.name: found.get(a) for a in actors},
                         {named.name: None, "One": base, "Two": None, own.name: base + 1, "Three": None})
