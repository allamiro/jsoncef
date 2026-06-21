# Machine Learning Roadmap (assistive, optional)

ML in `syslogcef` is an **assistant for building mappings**, never a transformer
on the conversion path. Deterministic parsing and mapping always run first; ML is
consulted only for unknown or low-confidence events, and only to produce
**human-reviewable suggestions**.

## Guiding principles

- Deterministic rules first. A known source must never depend on a model.
- ML output is a suggestion with a confidence score, a reason, and a review flag.
- No silent transformation, no black box on the hot path, full audit trail.
- ML stays an **optional** dependency; normal conversion needs zero ML libs.

## Where ML helps vs. where rules win

| Task | Verdict |
| --- | --- |
| RFC3164/5424 parsing, PRI, CEF escaping | **Rules.** Fully specified; ML adds only risk. |
| Severity from syslog PRI / `log.level` | **Rules.** Deterministic table. |
| Known ECS field -> CEF key | **Rules.** Explicit map. |
| Source detection for an *unknown* log | **ML helps.** Classify cisco/linux/f5/vmware/elastic/generic. |
| Field-mapping suggestions for an *unknown JSON schema* | **ML helps.** Suggest `client_ip -> src`, etc. |
| Event category (auth/network/firewall/...) | **ML helps** when no `event.category` exists. |
| Severity when no severity signal exists | **ML helps** as a low-confidence hint. |
| Anomaly / format-drift detection | **ML helps** as a monitoring signal, not a transform. |

## Proposed module layout (not yet implemented)

```
src/syslogcef/ml/
  feature_extraction.py   # token/shape/key features from a raw event
  source_classifier.py    # event -> {source_type, confidence}
  mapping_suggester.py    # unknown JSON keys -> suggested CEF keys
  severity_suggester.py   # event -> suggested severity + confidence
  confidence.py           # scoring + thresholds
  review_queue.py         # persist suggestions for human approval
```

## Suggestion contract

```json
{
  "source_type": "cisco",
  "confidence": 0.91,
  "suggested_mapping": {"src_ip": "src", "dst_ip": "dst", "username": "suser"},
  "reason": "Cisco ASA action keywords and IPv4 src->dst layout detected",
  "requires_human_review": true
}
```

## Recommended flow

```
event -> deterministic parser -> deterministic source detector -> deterministic mapper
      -> if unknown / low confidence:
           ml.source_classifier
           ml.mapping_suggester
           ml.severity_suggester
           confidence scoring
           review_queue (human approves)
      -> approved mapping profile (becomes a normal deterministic mapping)
      -> CEF serializer
```

## Phased plan

1. **PoC (offline).** Feature extraction + a lightweight source classifier
   (e.g. logistic regression / gradient-boosted trees on character/keyword
   features) trained on the bundled fixtures. Emit the suggestion JSON; no wiring
   into the converter. Optional extra `pip install syslogcef[ml]`.
2. **Mapping suggester.** Fuzzy/embedding match of unknown keys to the CEF
   dictionary, surfaced via a `syslogcef suggest` subcommand that writes a draft
   `--mapping-file`.
3. **Review workflow.** Persist suggestions, let an analyst approve them into a
   versioned mapping profile (the audit trail).
4. **Monitoring.** Anomaly/drift detection over field distributions to flag new
   formats — alerting only, never mutating output.

The end state: ML accelerates authoring deterministic mappings; the conversion
itself remains 100% deterministic and reproducible.
