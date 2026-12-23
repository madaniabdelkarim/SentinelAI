# SentinelAI — Legal References & Reading Notes

**This document is an educational reading map, not legal advice. SentinelAI does not claim GDPR or EU AI Act compliance.** Primary legal sources are the official EUR-Lex texts below; Wikipedia is used only as introductory reading and never as the final authority.

## Primary sources (official)

| Instrument | Official text (EUR-Lex, FR) | Identifier |
|---|---|---|
| EU AI Act — Regulation (EU) 2024/1689 | https://eur-lex.europa.eu/legal-content/FR/TXT/?uri=CELEX:32024R1689 | CELEX:32024R1689 |
| GDPR — Regulation (EU) 2016/679 | https://eur-lex.europa.eu/legal-content/FR/TXT/?uri=CELEX:32016R0679 | CELEX:32016R0679 |

Technical references:
- **MITRE ATT&CK** — https://attack.mitre.org/ (Enterprise matrix; technique IDs used in this project were verified against the live site on 2026-12-23, website era v20.1).
- **Sigma** — https://sigmahq.io/ (rule specification: https://sigmahq.io/docs/digging-deeper/rules.html).
- **IBM Carbon Design System** — https://carbondesignsystem.com/ (design reference only; no proprietary assets copied).
- **RFC 5737** — IPv4 documentation address ranges used for all synthetic indicators: https://datatracker.ietf.org/doc/html/rfc5737.

## GDPR — provisions relevant to this project's engineering choices

| Provision (GDPR) | Relevance | What SentinelAI implements (educational) |
|---|---|---|
| Art. 5(1)(c) — data minimisation | Process only what is necessary | Synthetic demo data; truncated AI payloads; bounded imports |
| Art. 5(1)(e) — storage limitation | Keep data no longer than needed | Configurable retention + on-demand purge |
| Art. 17 — right to erasure | Delete personal data on request | Workspace clear + retention purge (local tooling analogue) |
| Art. 25 — data protection by design & by default | Defaults should protect data | External transmission off by default; local-only processing; secrets env-only |
| Art. 32 — security of processing | Appropriate technical measures | Parameterized SQL, validation, access limited to local OS user, audit trail |
| Arts. 13–14 — transparency | Inform data subjects | UI disclosure of what is sent to AI/threat-intel providers |

**Caveat:** implementing these patterns in a student project is not a compliance assessment. Real processing of personal data would require a lawful basis, a records-of-processing context, DPIA where applicable, and controller/processor analysis — none of which exists here.

## EU AI Act — provisions relevant to this project

| Provision (AI Act) | Relevance | What SentinelAI implements (educational) |
|---|---|---|
| Risk-based approach (Title III, Annex III) | High-risk classification depends on intended purpose | This tool is a local educational assistant; no high-risk use case (no law enforcement, biometrics, or critical infrastructure control). A real deployment would need its own classification. |
| Art. 50 — transparency obligations | Users must know they interact with AI / AI-generated content | Provenance banners on every AI output; provider/model disclosure; consent before transmission |
| Human oversight (Art. 14, for high-risk systems) | Meaningful human control | AI is advisory only; all actions require explicit human approval; no automated decisions |
| GPAI transparency (Art. 53, for providers of general-purpose models) | Applies to model providers, not this app | SentinelAI consumes a third-party model via API; it documents the provider and does not train models |

**Caveat:** the AI Act's obligations attach to providers/deployers in specific roles and risk classes. This project makes no claim to fulfil them; it only demonstrates corresponding engineering safeguards.

## Introductory reading (secondary — not authoritative)

- Wikipedia: "General Data Protection Regulation", "Artificial Intelligence Act" — useful for orientation only; always confirm against the EUR-Lex texts above.
- MITRE ATT&CK "Getting Started" and Sigma documentation — technical, authoritative for their own specs.

## How to verify

1. Open the EUR-Lex CELEX links (official journal texts, all EU languages).
2. For ATT&CK technique IDs, open `https://attack.mitre.org/techniques/TXXXX/` (sub-techniques: `/TXXXX/YYY/`).
3. For Sigma syntax, consult the specification link above; this project's supported subset is documented in `docs/DETECTION_ENGINE.md`.