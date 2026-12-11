# Offline scoring sanity check: historical public email

Measured on commit d42b3f0a6282283cb168bd1882ed7e40a9e7b47d, an installed PAW wheel on Linux
with Python 3.12.16, on 2026-12-11. No scoring weights, profiles, thresholds,
classifier code, or sealed cases were changed.

## What was measured

Ninety emails were processed by the real installed `paw full` worker in strict
profile and application offline mode (`--no-egress`): 30 per source label,
in nine batches of ten. All 90 originals matched the selected SHA-256,
all 90 seals verified, and all 90 persisted calculations reconciled with
the sum of finite components, clipping, display rounding and the native
decision thresholds. All 17 focused scoring contract tests passed.

| Source label | Scored | Min / median / max | At or above suspicious (0.52) |
| --- | ---: | --- | ---: |
| Historical phishing | 30 | 0.05 / 0.05 / 0.05 | 0 |
| Easy ham | 30 | 0.05 / 0.05 / 0.20 | 0 |
| Spam, not independently adjudicated | 30 | 0.05 / 0.05 / 0.20 | 0 |

All 90 decisions were **Inconclusive**, not benign. The strict profile adds
0.05, and that was the only nonzero component for these 30 phishing-labeled
messages. PAW inventoried URLs in 29 of those messages; presence of a URL
is not itself a reason to raise the score. Independent authentication was
not completed for any message, network enrichment was skipped, and all
90 coverage records were partial. Observed blocked operations: zero.
That describes the PAW application guard, not OS-level isolation.

Tie-adjusted pairwise ranking (higher = more suspicious) was 0.3833 against
easy ham and 0.4833 against corpus-labeled spam. The latter is a comparison
with spam, not a false-positive estimate: that cohort was not independently
checked for phishing. These are exploratory old, source-confounded cohorts
with duplicate subjects removed within each source, not a current
independently adjudicated holdout or a reason to lower the threshold.
They do show that the current offline strict score did not flag any of the
30 phishing-labeled messages in this run.

## Source and repeatability

- [Jose Nazario phishing archive](https://www.monkey.org/~jose/phishing/),
  `phishing0.mbox`, SHA-256
  `6184b0a34ed8cbbb252676e21c1eab9eac5fa4be89c61e30cc9954ebbb25d848`.
- [Apache SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/),
  `20030228_easy_ham.tar.bz2`, SHA-256
  `2b7b65904bcfcc31d2b5f51946f2d261370b257402cbbd62930b46ab83367438`;
  `20030228_spam.tar.bz2`, SHA-256
  `c08debc32413804949a866be45ef78195cec2cbafd1da744ed76cdb860589743`.

Read mbox messages as bytes with Python `mailbox.mbox.get_bytes(key, from_=False)`;
read regular archive members whose basename matches `[0-9]+\.[a-f0-9]+`, without
extracting archive paths. Keep messages up to 256 KiB with nonempty From
and Subject fields, using `BytesHeaderParser(policy=policy.default)`. Within
each cohort, lowercase the decoded subject and collapse whitespace; retain
the lowest SHA-256 per normalized subject, then take the 30 lowest digests.
Eligible unique subjects: 240 phishing, 1,574 easy ham, 456 spam. Use the
digest as the EML filename and divide each cohort into independent batches
of ten in digest order. Run each batch from its own work directory:

```text
python -I -m paw full inputs --no-egress --deadline 180 --stage-timeout 60
```

Reconcile `report/score.json` against `execution.json`,
`analysis_coverage.json`, original input hash and seal. Aggregate the native
unrounded decision score, count all ties as half a pairwin, and do not infer
a label from an inconclusive verdict. Raw email and case artifacts are
not included in this repository note.

## Consequence

Keep the score as an explainable heuristic, separate from the evidence and
from an external AI assessment. Before treating it as a decision rule,
freeze a recent, independently labeled set with multiple campaigns and
hard negatives (legitimate account notices and commercial spam), separated
by campaign and time. Report false positives, missed cases and abstentions
on that set before changing thresholds. No online lookup or external model
was part of this test.
