# Extraction methodology

Cross-collection notes. Everything here was measured in `case-law/`, `cultural-heritage/`
or `thesis/`; where the three disagree, the disagreement is stated rather than averaged.

The single most expensive mistake in all three collections is **engineering against a wall
before classifying it**. A 403 can be an ASN score, a bot heuristic, a TLS fingerprint, a
real geo-lock, a login, or our own malformed URL. Those need five different responses, and
four of them are cheap. Classify first.

---

## 1. Classify before you engineer

Run these in order. Stop at the first one that answers.

| #   | Test                                                                                  | What a pass means                                                                                                                                      |
| --- | ------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1   | Retry with **browser headers** and a real TLS fingerprint (`curl_cffi` impersonation) | **bot-wall** — not a geo or network problem. Brazil's STF: 403 with default curl, **200 with a browser UA**                                            |
| 2   | Try a **real browser** on the same address                                            | **bot-wall / PoW**. Anubis and most Cloudflare managed challenges pass here. BAILII reads as "Anubis blocked" and is simply proof-of-work              |
| 3   | Check **TCP reachability from other countries** (e.g. check-host.net, port 443)       | reachable from many countries but not ours = **ASN**; reachable only from the target country = **geo**; reachable from nowhere = **down**, not a block |
| 4   | Look for an **official bulk or open-data route**                                      | the portal is irrelevant. Légifrance 403s to curl while DILA's open-data tarballs serve the same case law anonymously                                  |
| 5   | Check whether **we already hold it**                                                  | the cheapest possible outcome                                                                                                                          |

Only after all five should egress or a solver be budgeted.

### Labels

Use these, consistently, across collections:

- **bot-wall** — passes in a browser or with a real fingerprint
- **ASN** — datacentre IP class is being scored; any residential-grade path works
- **geo** — country-specific, proven by a multi-country test or an explicit message
- **pow** — proof-of-work challenge (Anubis, Cap.js); solvable in-process
- **captcha** — image or interactive captcha; a hard stop, not a retry
- **login** — account required
- **down** — unreachable from everywhere, including the target country

The distinction between **pow** and **captcha** decides whether a source is workable at
all, and the distinction between **ASN** and **geo** decides whether money is spent on a
residential proxy or an in-country exit. Neither is visible in a status code.

### Our own egress is a confounder in every probe

All three collections were probed from a Scaleway datacentre address in Paris. Cloudflare,
Akamai, Imperva, DataDome, F5 and AWS WAF all score the ASN. So a large share of the
"blocked" labels in the regional reports are about the IP class and not about the country,
and any report that does not say which egress it used cannot be read.

---

## 2. Exit IPs versus browser-grade crawling

The two collections reached different conclusions, and both are right about what they
measured:

- **case-law**: genuine geo-locks are rare (Indonesia, Turkey's Yargıtay, Bulgaria). Most
  apparent geo-blocks were ASN scoring. Conclusion: _spend the budget on a
  residential/browser-grade crawler, not on in-country exits._
- **thesis**: 21 Asian hosts refuse TCP/443 from Europe outright — Taiwan NTU, NCKU, most
  of Vietnam — plus several Saudi hosts that SYN-drop per host. Conclusion: _exit IPs are
  the binding constraint._

Both hold because they are about different host populations. The reconciliation:

1. A **residential or browser-grade path converts more hosts per unit of cost** and should
   be built first. It fixes every bot-wall and every ASN score at once.
2. An **in-country exit is only justified for hosts that fail test 3** — reachable from the
   target country and nowhere else. That set is small and worth sizing before buying.
3. Some filters are **per-destination**, where no exit helps: Iran's Ganj filters by the
   destination host, so the document is unreachable from everywhere. That is a content
   absence, not a wall, and belongs in `closed.md`.

A useful asymmetry: one Iranian host is reachable from every test node **except** France,
which means any non-French exit works — the cheapest possible fix, and invisible without
the multi-country test.

---

## 3. Finding the route

### OAI-PMH is the best route and is often absent, hidden, or lying

OAI-PMH is the first thing to try on any repository and the first thing to stop trusting.

**It is frequently not there at all.** Large repositories with no OAI endpoint are normal,
not exceptional — "no OAI" is a routing decision about which technique to use next, never
evidence that a repository is empty or closed.

**The backend may live on a different hostname.** On DSpace 7/8, `/server/oai/request`
returns the Angular shell. Fetch `/assets/config.json`, read `rest.baseUrl`, and OAI is at
`<restBaseUrl>/oai/request`. This single step unlocked nine African university
repositories. It is **not findable by path-guessing**, so a census built on path-guessing
systematically understates reachability.

**And the endpoint is often on a different hostname entirely.** A dedicated `oai.`
subdomain is the norm for national libraries and publishing platforms: Gallica's OAI is at
`oai.bnf.fr/oai2/OAIHandler`, OpenEdition's at `oai.openedition.org`. **Always try
`oai.<host>` before concluding a repository has no OAI.**

**The path is platform-specific, and a DSpace-derived path list only finds DSpace.**
ContentDM serves OAI at `/oai/oai.php`, DergiPark at `/api/public/oai`; DLXS, Hyrax,
Islandora, Omeka and Janeway differ again. Detect the platform from the homepage first,
then use that platform's endpoint.

Measured cost of ignoring those two points: a sweep of ten common paths on the repository
hostname reported "no OAI" for **13 of 14** large repositories. Hand-checking six of the
thirteen found working OAI on four. The miss rate was a property of the probe. Treat any
bulk "no OAI" result as unproven until platform detection has been run.

**A source's registered homepage URL goes stale.** OpenAlex lists DergiPark at
`dergipark.gov.tr`; it lives at `dergipark.org.tr`. Any host-level join built on
registered URLs inherits that staleness — and 64% of OpenAlex's repository sources carry
no homepage URL at all, so such a join covers a third of the universe at best.

**An empty index does not mean an empty repository.** 14 hosts returned `noRecordsMatch`
for every verb, prefix and set while holding real content — University of Nairobi's 118,232
items among them. Before writing a host off, check REST:
`/server/api/discover/search/objects?dsoType=item&size=1` → `page.totalElements`.

**The default metadata prefix usually hides the files.** `oai_dc` is the default and is the
worst choice almost everywhere:

    Skemman   oai_dc    -> only hdl.handle.net links, zero file urls
              uketd_dc  -> 262 file urls per 100 records
    DiVA      swepub_mods, not oai_dc
    SNU       uketd_dc, not oai_dc

Enumerate `ListMetadataFormats` and test every advertised prefix before concluding a
repository is metadata-only. Three repositories in one day were nearly written off this way.

**Paging ceilings are silent.** DNB's SRU answers normally at `startRecord` 1, 9,901 and
50,001, then at 250,001 returns HTTP 200 with zero records, no total and **no diagnostic**.
A straight walker stops a fraction of the way in and looks like it finished. Slice every
walk — by year, by set, by court — so no slice approaches the ceiling, and make each slice
independently resumable.

**`from`/`until` filter on the datestamp, not on publication date.** An API date filter
reports when the system last touched a record. Using it as a publication-year filter
silently drops most of a corpus.

**`ListRecords` returns oldest first**, and yield is decade-dependent: DNB is 17% open for
1995 and ~83% for 2005–2017. Never judge a repository from the head of an ordered list.

**Set-scope where the repository mixes content types.** Russian university repositories are
dominated by учебные пособия and методические указания; harvesting unscoped collects course
handouts at scale. `elar.urfu.ru` exposes _Авторефераты и диссертации_ as a set — use it.

### Platform endpoints, measured across 616 repositories

| platform               | endpoint                                                                                             |
| ---------------------- | ---------------------------------------------------------------------------------------------------- |
| DSpace 5/6             | `/oai/request`                                                                                       |
| DSpace 7/8             | `/server/oai/request`, after `/assets/config.json` → `rest.baseUrl`                                  |
| DSpace-CRIS            | `/oai/openaire` **only**                                                                             |
| EPrints                | `/cgi/oai2`                                                                                          |
| Elsevier Pure          | `pure.<domain>/ws/oai` — **the portal host 404s**                                                    |
| MyCoRe                 | `/servlets/OAIDataProvider` (fingerprint in `content/index.xml`, behind a meta-refresh)              |
| DIGIBIS                | `/i18n/oai/oai.cmd`                                                                                  |
| ContentDM              | `/oai/oai.php`; emits **no `completeListSize`** — totals come from `dmwebservices`                   |
| dLibra                 | `/dlibra/oai-pmh-repository.xml`                                                                     |
| Esploro                | `/view/oai/<ALMA_INST_CODE>/request`; the code is not discoverable from the portal                   |
| OJS / OMP              | `/ojs/index.php/<code>/oai`, per journal; read the code from the atom-feed link in the homepage head |
| Omeka                  | `/oai-pmh-repository/request`                                                                        |
| Hyrax                  | `/catalog/oai`                                                                                       |
| Stacks (Drupal+Fedora) | `/fedora/oai`                                                                                        |

**Sibling hostnames are the rule, not the exception.** `oai.bnf.fr` for Gallica,
`oai.openedition.org`, `daten.digitale-sammlungen.de` for BSB, `kalligeneia-api.aua.gr` for
AUA, `pure.`/`ris.`/`air.` for CRIS portals.

**But a sibling-hostname rule can produce a FALSE POSITIVE, which is worse than a miss.**
`pure.knaw.nl` answers with 234,771 records and is the KNAW Publication Repository — a
different repository from DANS, whose host triggered the rule. Always check `repositoryName`
against the host you were asking about. Likewise `cemadoc.cemagref.fr` resolves to all of HAL
INRAE (521,900 records): the successor institution's whole archive, not that host's holdings.

### The valid (set, metadataPrefix) pair is a combination, not two free choices

Measured on the Czech Academy's ASEP:

    set=A2KAV  + oai_dc_st     ->  180,283 records
    set=XXX    + oai_marcxml   ->      534
    set=A2KAV  + oai_marcxml   ->  cannotDisseminateFormat
    set=XXX    + oai_dc_st     ->  cannotDisseminateFormat
    no set, any prefix         ->  noRecordsMatch

Testing prefixes globally and sets globally finds neither working combination. A partial route
recorded 94,724 of the 180,283 available. **Enumerate the pairs, not the axes** — and note that
`noRecordsMatch` without a set does not mean the repository is empty.

### An SPA shell answers every OAI verb with HTTP 200

`bibliotekanauki.pl` returns the same 2,893-byte Angular shell for `verb=Identify`,
`verb=ListMetadataFormats`, `verb=ListRecords` **and** for `/sitemap.xml`. There is no OAI
endpoint at all. Reading the status code recorded it as live for days.

Test that the body contains `<OAI-PMH>`, never that the request returned 200. The same rule
catches the inverse case — a repository that serves WAF HTML with a 200 to a browser
fingerprint and clean XML to curl.

### Retrievability is the filter. Licence is not.

This project is **not limited to openly licensed material**: it operates under fair use with a
US partner, and under the EU text-and-data-mining exception. So `all rights reserved`,
`info:eu-repo/semantics/restrictedAccess` or an absent licence statement are **not** grounds to
exclude a document. The only thing that excludes a document is that the file does not come down.

Keep the two apart, because they look identical in a metadata field and they are not:

- **A licence statement is metadata.** It describes terms, not enforcement. An item marked
  `all rights reserved` frequently downloads anonymously.
- **A technical refusal is enforcement.** HTTP 401/403 at the bitstream, a login wall, a
  captcha. That is what removes a document from scope.

Measured both ways on the same day:

    upcommons   92,354 of 297,527 items with a file carry a restricted rights statement
                AND return HTTP 401 with a zero-byte body at download -> genuinely out of reach
    openagrar   88% carry a restricted statement, but the CC-LICENSED items show no file link
                either -> rights was never the discriminator; the route was simply unknown

The openagrar case is the warning. I downgraded 168,746 records to ~20,000 on a rights
distribution, and then found that an openly licensed record from the same page had no
retrievable file either — so the rights split explained nothing. The landing pages are
10,853-byte stubs with no `MCRFileNodeServlet`, no `.pdf` href and no download text, and the
identifiers read `zimport_mods_*`: imported catalogue records rather than deposits.

**So: sample a download, not a licence.** Where a `rights` facet correlates with a 401 it is a
useful pre-filter that saves requests — but establish the correlation by fetching, and never
use the facet as a stand-in for permission.

### Four kinds of negative, and only one is a real absence

Measured over 616 repositories, **roughly half of all first-pass negatives were the
instrument, not the host**:

- **genuine 404 / module off** — the only real absence. Even then, look for a non-OAI bulk
  surface: a JSON API with a `numFound`, a sharded sitemap, per-record MODS, DataCite client ids.
- **blocked at our egress** — 403/503/challenge. Record the endpoint and stop. A useful tell:
  if `/oai` returns 403 while a nonsense path returns 404, the endpoint is real.
- **no TCP at all** — needs an in-region exit; no path guess will help.
- **live endpoint, zero records** — answers `Identify` cleanly and returns `noRecordsMatch` on
  every prefix. Not a 404, not a block: it has published nothing.

And four instrument faults that each cost multiple hosts:

1. A path list derived from DSpace and EPrints finds DSpace and EPrints.
2. **Browser impersonation causes failures.** Japanese WEKO/JAIRO return 406 to `chrome124`
   and answer a plain `curl/8.4`; other hosts serve WAF HTML to a browser fingerprint and
   clean XML to curl. Never assume impersonation is strictly better.
3. **Try every transport before concluding anything.** A probe that returns the first non-406
   response will accept a 200 carrying WAF HTML and never reach its own fallback. Loop until
   the body contains what you asked for — here, `<OAI-PMH>`.
4. **TLS verification manufactures "unreachable"** on broken chains and wildcards that miss
   three-level subdomains. And scheme matters: some hosts refuse https and serve OAI on plain
   http.

### A registered source is not a repository

Across 616 OpenAlex repository sources: one was Springshare LibGuides, one an unrelated
commercial sound-effects company, one a FastAPI app returning `{"detail":"Not Found"}`, one a
hostname with a typo in the registry itself, and one a wildcard DNS entry resolving to an
institution's apex — for a university in a different city than the label claimed. Check that a
source is the thing it says it is before probing it, and never reverse a label into a hostname.

### When OAI is absent or useless

In rough order of how often they work:

| route                           | where it applies            | note                                                                                                                             |
| ------------------------------- | --------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| **REST / `discover`**           | DSpace 7/8                  | works where OAI returns nothing; also gives totals for sizing                                                                    |
| **Official bulk / open-data**   | national systems            | often makes the portal irrelevant; DILA tarballs, `opendata.justice-administrative.fr` zips, CKAN yearly dumps, AWS open buckets |
| **IIIF**                        | heritage, libraries         | manifest per item, often entirely unauthenticated even where the viewer is walled                                                |
| **SRU**                         | national libraries          | Delpher, DNB                                                                                                                     |
| **Sitemap → handle list**       | anything with SEO           | Taiwan NTU: sitemap → 90,607 handles → `citation_pdf_url`                                                                        |
| **`citation_pdf_url` meta tag** | publisher-style pages       | the single most reliable landing-page signal                                                                                     |
| **Resolver hop**                | `doi.org`, `hdl.handle.net` | these are redirects, not walls; 396,803 such rows were sitting in one queue unfetched                                            |
| **Third-party dumps**           | HF, AWS, Kaggle, Zenodo     | frequently covers 60–70% of a national corpus with no crawl at all; check before building anything                               |
| **Wayback CDX**                 | dead or walled hosts        | HEC Pakistan ~8,190                                                                                                              |

**Walk to the ORIGINAL bundle.** On DSpace the LICENSE bundle is returned first and 401s;
one host scored 0/20 instead of 11/20 without the walk, and UNAM was 0/96. Within ORIGINAL,
take the **largest** bitstream — the first is often a 4-page abstract.

**A meta-refresh stub is not the item page.** `teses.usp.br` resolves a DOI to a
1,195-byte page whose only content is a refresh. It is HTTP 200, and anything that scores
it for a file link records the document as walled. Follow the refresh.

**Never reverse a host slug.** Slugs flatten hyphens to dots:
`www.research.collection.ethz.ch` is really `research-collection.ethz.ch`. Three
"DNSError" results in one probe were self-inflicted this way; 375 hosts were broken by it
once. The queued URL carries the real host — use that.

---

## 4. Per-wall technique

### Proof-of-work: Anubis, Cap.js

Solvable in-process and cheap. Anubis v1.27.0: read `<script id="anubis_challenge">`, find
a nonce where `sha256(randomData + nonce)` meets the stated difficulty, POST `id`,
`response`, `nonce`, `redir`, `elapsedTime` to
`/.within.website/x/cmd/anubis/api/pass-challenge`. Difficulty 2 is ~256 hashes and about
1.6 s. Clear the cookie once per host per session.

Two traps that look like solver bugs and are not:

- **A solve that yields HTML is not a failure of the solve.** If the queued URL is a
  landing page, a correct solve returns the landing page and the lane scores `not_pdf`.
  Those hosts need **solve then landing-walk**, two stages. One bundle ran at 0 ok / 56
  fail for exactly this reason while the solver was working perfectly.
- **A divert-Anubis-hosts flag defaults to on** in a general lane, which is right for a
  general lane and exactly backwards for a lane whose purpose is Anubis. One lane ran at
  7% until the flag was turned off, then 50%.

### Cloudflare

Three distinct things wear the same name:

- **ASN scoring** — a plain 403, often with no cookie issued at all. The site is open; our
  address class is not. `theseus.fi` returns 200 / 482,386 bytes / `%PDF-1.5` in a
  residential browser and 403 from our servers. ~81,000 documents across four Finnish
  repositories are plausibly on this one mechanism. **Fix: residential path or in-browser
  collector.**
- **Managed challenge** — passes in a real browser. Workable.
- **"I'm Under Attack"** — effectively a hard stop for scripted clients; needs a different
  exit country or a browser.

Turnstile is a separate interactive widget and should be labelled **captcha**, not pow.

### AWS WAF

`challenge` and `captcha` are different products and the distinction is the whole decision:
`challenge` is a token flow a client can complete; `captcha` is a hard stop. Two
repositories with 45,344 rows are `challenge` and workable; one with 31,233 is `captcha`
and should be taken for metadata only.

### Imperva, DataDome, F5, TLS fingerprinting

All score the client, not the country. Imperva typically returns HTTP 200 with a
~961-byte JS stub; F5 returns a JS wall on the portal while an adjacent API is clean. The
TLS fingerprint is part of the address: `chrome124` draws HTTP 406 from Japanese WEKO3
repositories where `safari17_0` is served normally — same URL, same machine, same second.
Any host class recorded as `http406` should be re-probed with a second fingerprint before
being believed.

### JS cookie challenges

Korean repositories gate on a `js-challenge` cookie whose token sits inside the ~990-byte
stub that looks like a failed response. Without reading the stub, SNU's 184,598 records
look metadata-only.

### Geo

Rare, and only provable by a multi-country test or an explicit message ("Access Denied,
Country: FR"). Genuine cases found so far: Indonesia's putusan3, Turkey's Yargıtay,
Bulgaria's legalacts. Partial IP filtering is more common than strict geo — Israel's
supreme court is reachable from IL, UK, US, CH and not from FR or NL, so a UK exit
probably works and an Israeli one is not required.

### DPI and payload-size throttling

Not a block at the handshake. Russia's RSL image API answers, then stalls on responses
over ~16 KB from France — a TSPU signature. A small probe passes and the real fetch hangs,
so this is invisible to any test that only checks status.

### Login and captcha

Bottom of the pile. Record them, do not retry them, and do not let a "solver exists"
argument move them up: an image captcha on every document download makes a source
uneconomic even when each individual solve is possible.

---

## 5. Verification — content, never status

**A block can be a 200.** CyberLeninka returns 503, then mutates into
200-with-the-body-stripped; two separate harvesters kept running blind, logging 471 and
9,893 "empty" results. Block detection must test for the expected container, not the
status code.

**For PDFs, gate on `%PDF-` magic AND a `%%EOF` trailer.** Measured HTTP 200 failures
across these collections: a 4,531-byte HTML page, a 1,029-byte cookie challenge, a login
page served inline, a 961-byte JS stub.

**Completeness is not sufficiency.** A one-page repository licence form is a perfectly
well-formed PDF — correct header, valid trailer, right content-type. 45 were collected
instead of theses and passed every structural check. Only reading page one separated them.
Where one exact byte-size is shared by thousands of files, that is a server template.

**Size checks prove the transfer, not the source.** 49 truncated PDFs with real sizes —
one 19.99 MB — passed a size-only comparison perfectly, because the source itself was
short.

**Read samples before drawing a conclusion.** General statistics never settle what a text
is. Scrambled reading order, mislabelled language, and OCR that hallucinates in the wrong
script all pass cheap metrics; index and table pages parse clean, keep the numbers and
invent the text.

**A count taken during a write is neither the before nor the after.** A tree walk that
overlaps an active push picks up objects mid-flight and looks like a discrepancy.

---

## 6. Identity and dedup

**Hash content.** One file was served under **351 distinct identifiers** — a 503-page
dissertation catalogue. No identifier-level dedup can see that. Nor can `(bytes, pages)`:
two clusters with identical byte size _and_ identical page count turned out to be
genuinely distinct documents sharing a template cover page.

**A filename is not an identifier.** Where a key is derived as
`HMAC(norm_identifier(ident, host))`, the normalisation is host-dependent and 98.5% of
filename-derived keys did not match the registry's key for the same file.

**One document can live in several key spaces** — canonical key, legacy key, on-disk
filename. A dedup check that knows only one of them returns a confident zero. One such
zero hid 33,685 already-delivered documents; another nearly caused 19 delivered documents
to be deleted as duplicates.

**A matcher's confident zero deserves more suspicion than a noisy answer.** It usually
means the matcher answered an adjacent question.

---

## 7. Rate, concurrency, politeness

**Request identity: never name the organisation.** No `Pleias`/`PleIAs` (or any project/org identifier, contact URL or email) in User-Agent or any header or payload. Use a generic current browser UA or the tool default.

**Rate limits are per-address, and concurrency is a separate lever from rate.** A per-host
interval enforced per process means N machines multiply the aggregate N times. Two lanes
against one host from one address cost all five addresses at one repository. But some hosts
cap connections rather than rate: one tolerates 3 concurrent connections at the same
request rate (85% vs 75% open), and another is bandwidth-limited per connection — 1.48
files/min at 2 workers, 3.6 at 6, request rate unchanged. **Measure which limit a host has
before choosing a lever.**

**A shared backend is one host.** A per-host limit is no limit when several hostnames sit
on one backend — several portals of one national system must be throttled together.

**A per-item verdict is not host health.** Counting 401/403/404/410/not-a-PDF as host
failures walled two live repositories permanently. Breaker logic must distinguish "this
document is not available" from "this host is not answering".

**A transport error is worth retrying; a verdict is not.** One host reset 19% of
connections under 6 workers; halving the workers removed the resets and cost 4 good
documents a minute, while retrying the reset gave 21/min with no loss. A `nolink` or
`not_pdf` must never be retried — those carry information.

**A 429 costs no time, so failure accelerates a crawler** into the limit. Back off on the
rejection, not just on success.

**Where a collector reuses a human's cleared session, the interval is the mechanism.**
1.5 s got a home address blocked outright on one site — locking the person out of their own
browsing — while 12–15 s held indefinitely. No jitter and no fabricated user agent: pacing
a session a person cleared is a different thing from imitating a person, and that
distinction is what keeps the route legitimate.

---

## 8. In-browser collection

For a source that is open in a browser and blocked from a datacentre, a collector running
inside the page is the route. Three things it must get right:

- **Check `content-disposition` before building anything that depends on a download.**
  Where files are served inline, an anchor click navigates to a viewer and saves nothing,
  however the click is targeted.
- **A localhost bridge is unreachable from an https page.** The request _hangs_ rather
  than failing, which presents exactly as a frozen renderer.
- **What works: same-origin `fetch` → verify → `Blob` → `a.download`.** A blob URL is
  same-origin to the page, so the filename is honoured and files can be named by
  identifier.

Two operational traps, both of which cost hours:

- **A hidden tab gets frozen.** Timers stop and fetches never settle, which is
  indistinguishable from a dead session. The tab must stay visible.
- **A wall served with a non-200 status will be misclassified** if the status is checked
  before the body, so the stop-on-wall guard never fires. When that happened, every
  subsequent item was marked permanently complete and 2,410 had to be reopened by diffing
  the done-list against the files actually on disk.

---

## 9. Operational discipline

**Build skip-sets from the files, not from a manifest.** A manifest records what was
_fetched_; a drain moves the file and leaves the manifest behind. Registering unverified
manifest rows produced 2,655,294 phantom documents in one pass. Undercounting happens too:
one manifest showed 80 files where disk held 640.

**Write incrementally.** Three finished runs were destroyed by a single final write.
Flush every N rows, and record failures with a reason rather than dropping them.

**Make everything resumable by reality.** A lane that skips what is already on disk can
have its queue rebuilt freely. A lane that depends on a cursor file replays or skips
silently when that file goes stale — one stale work file replayed an entire queue and cost
two wrong hypotheses.

**Never let a failing run look like an idle one.** If the progress line only prints on
success, a fully-failing lane prints nothing and reads as quiet. Log on failure too.

**Classify counts.** V verified at the source, D derived, E estimated, R reported by a
third party. A declared record count is not a collection opportunity: the four filters are
type, file URL, embargo and **a verified download**, and the fourth eliminates most of it —
~71,000 declared thesis records in one region yielded ~0.

**Never scan storage recursively when a targeted walk will do.** And beware the opposite
error: a depth-limited or name-limited search produces confident negatives it cannot
support. One search for a corpus reported "not on any machine" when it was four levels
deep under an unrelated parent, with shard filenames that did not contain the corpus name.

**Process patterns self-match.** `pkill -f`, `pgrep -f` and `ps | grep` all match the
command line that contains the pattern, including their own. This killed the operator's own
session repeatedly. Build patterns at runtime, or exclude the current process and its
ancestors explicitly.
