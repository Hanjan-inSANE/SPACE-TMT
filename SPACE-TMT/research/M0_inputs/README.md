# Source inventory

The 30 files below are the inputs behind the research tables. The [manifest](manifest.json) records the source locations, SHA-256 digests and compression details. [Acquisition records](sources.json) preserve upstream version pins and collection notes. Dates and versions describe the archived material. Some source URLs point to changing catalogs.

Run `python -B scripts/m0_verify.py` from the parent research directory to verify all packaged files and their decompressed payloads. Third-party data, standards and reports retain the terms of their publishers. The project license does not relicense those sources.

## English localization

Five files have localized copies in this release. The Enterprise and Mobile ATT&CK snapshots use English attribution for the ESTsecurity ALYac Blog citation. The Mobile description of DocSwap (S9005) uses the English translation that MITRE supplied for the application name. These changes preserve the source URLs and all ATT&CK object IDs. The three Excel workbooks in the SPARTA directory use the English name of the Malgun Gothic font in their theme metadata. Every worksheet is byte-identical to its source.

For these five entries, `upstream_sha256`, `upstream_stored_sha256` and `upstream_bytes` preserve the original payload digest, original stored-file digest and original payload length. Use these fields to compare an independently retrieved original with the acquisition record. The verification script checks the distributed copies using `sha256` and `stored_sha256`. The `localization` field describes each change.

## File inventory

| Source or collection | Version in the archive | Local file |
|---|---|
| MITRE ATT&CK Enterprise | 20.1 | [enterprise-attack-20.1.json.zip](attack/enterprise-attack-20.1.json.zip) |
| MITRE ATT&CK ICS | 20.1 | [ics-attack-20.1.json](attack/ics-attack-20.1.json) |
| MITRE ATT&CK Mobile | 20.1 | [mobile-attack-20.1.json](attack/mobile-attack-20.1.json) |
| MITRE CAPEC (STIX 2.1) | mitre/cti snapshot | [stix-capec.json](capec/stix-capec.json) |
| D3FEND ontology (source TTL) | Repository snapshot | [d3fend-protege.ttl](d3fend/d3fend-protege.ttl) |
| MITRE EMB3D (STIX 2.1) | 2.0.1 | [emb3d-stix-2.0.1.json](emb3d/emb3d-stix-2.0.1.json) |
| MITRE FiGHT | Website snapshot | [fight.yaml](fight/fight.yaml) |
| CTID Mappings: NIST 800-53 r5 ↔ ATT&CK 16.1 | attack-16.1 / rev5 | [nist_800_53-rev5_attack-16.1-enterprise.json](ctid_mappings/nist_800_53-rev5_attack-16.1-enterprise.json) |
| CTID Mappings: CISA KEV CVE ↔ ATT&CK 16.1 | kev-07.28.2025 / attack-16.1 | [kev-07.28.2025_attack-16.1-enterprise.json](ctid_mappings/kev-07.28.2025_attack-16.1-enterprise.json) |
| SPARTA STIX | v4.0.1 | [sparta_data_v4.0.1.json](sparta/sparta_data_v4.0.1.json) |
| SPARTA Notional Risk Scores | v4.0.1 site snapshot | [SPARTA_NRS_scores.xlsx](sparta/SPARTA_NRS_scores.xlsx) |
| SPARTA technique pages, related sections | v4.0.1 | [sparta_related_v4.0.1.json.gz](sparta/sparta_related_v4.0.1.json.gz) |
| MITRE CWE | cwec_latest | [cwec_latest.xml.zip](cwe/cwec_latest.xml.zip) |
| ESA SPACE-SHIELD STIX | Site snapshot collected on 2026-11-25 | [space-attack.json](spaceshield/space-attack.json) |
| SPARTA technique pages, original related sections including CWE priority | v4.0.1 | [sparta_related_raw_v4.0.1.json.gz](sparta/sparta_related_raw_v4.0.1.json.gz) |
| SPARTA countermeasure page sections (NIST, ISO, CSF, D3FEND, EMB3D, SPACE-SHIELD, NASA BPG, BSI, techniques, threats) | v4.0.1 | [sparta_countermeasure_sections_v4.0.1.json.gz](sparta/sparta_countermeasure_sections_v4.0.1.json.gz) |
| NIST 800-53 control → ISO 27001 as shown on SPARTA control pages | v4.0.1 | [sparta_nist_iso_v4.0.1.json.gz](sparta/sparta_nist_iso_v4.0.1.json.gz) |
| SPARTA mapping sections of all seven page types (technique, countermeasure, space threat, D3FEND technique, D3FEND artifact, ISO, NIST control) | v4.0.1 | [sparta_site_sections_v4.0.1.json.gz](sparta/sparta_site_sections_v4.0.1.json.gz) |
| SPARTA technique pages: Related CWE Classes table with the CWE name as shown (analysis input; same links as sparta_related_raw) | v4.0.1 | [sparta_cwe_labels_v4.0.1.json.gz](sparta/sparta_cwe_labels_v4.0.1.json.gz) |
| SPARTA Spacecraft Functional Decomposition: every subsystem node (185) with its SPARTA techniques, countermeasures, NIST SP 800-160 Vol 1 principles, Vol 2 resiliency techniques, CWE classes (with priority column) | v4.0.1 | [sparta_sc_decomp_v4.0.1.json.gz](sparta/sparta_sc_decomp_v4.0.1.json.gz) |
| SPARTA site pages not in STIX: SPARTA Requirements (SPR → NIST 800-53), Space Segment Control Tailoring (NIST control → countermeasure, MIN / CNSS baselines), Space System Cybersecurity Questionnaire, Risk Assessment, Threats by DiD layer, Threat Levels — all tables as raw cells and links | v4.0.1 | [sparta_related_pages_v4.0.1.json.gz](sparta/sparta_related_pages_v4.0.1.json.gz) |
| SPARTA site: every table of every entry page (countermeasure 90, space threat 44, NIST control 1,007, D3FEND technique 177, ISO 138, NASA BPG 14, IOB 193, tactic 9, D3FEND tactic 6): section heading and row IDs | v4.0.1 | [sparta_page_tables_v4.0.1.json.gz](sparta/sparta_page_tables_v4.0.1.json.gz) |
| SPARTA Requirements download (SPARTA-Requirements.xlsx): 551 requirements with Relevant Space Threats and NIST 800-53 columns | v4.0.1 | [SPARTA-Requirements_v4.0.1.xlsx](sparta/SPARTA-Requirements_v4.0.1.xlsx) |
| Aerospace VTR-2026-00702 Rev A Attachment 1 (Ground System Cyber Defenses and Risk-Based Tiering), combined workbook: ground function groups × DiD sub-layers → ATT&CK | Rev A | [VTR-2026-00702_RevA_Attachment1_Combined.xlsx](sparta/VTR-2026-00702_RevA_Attachment1_Combined.xlsx) |
| SPARTA NIST control pages: ISO 27001 section of every control listed on /countermeasures/references (1,007 pages; replaces the 605-page extract for E027) | v4.0.1 | [sparta_nist_iso_all_v4.0.1.json.gz](sparta/sparta_nist_iso_all_v4.0.1.json.gz) |
| MITRE ESTM (Embedded Systems Threat Matrix), STIX 2.1 export | STIX export 2025-09-30T19:51:52Z | [ESTM-Stix-2.1attack-patterns_full.zip](estm/ESTM-Stix-2.1attack-patterns_full.zip) |
| NASA Ames Research Center, "Cybersecurity Threat Assessment of Small Unmanned Aerial System (UAS) Aircraft Configurations" (C. A. Ippolito; slides, 12 pages; NASA NTRS 20190002592) | presented 2018-04-20 | [nasa_ntrs_20190002592.pdf](uas_reports/nasa_ntrs_20190002592.pdf) |
| NASA Ames Research Center, "Cyber Threats and Security Controls Analysis for Urban Air Mobility Environments" (K. Freeman, S. W. Garcia Jr.; 6 pages; NASA NTRS 20205011059) | final 2020-12-03 | [nasa_ntrs_20205011059.pdf](uas_reports/nasa_ntrs_20205011059.pdf) |
| MITRE Engenuity, "Overview of Security of Uncrewed Aircraft Systems (UAS): A Survey of Existing Work" (M. Vanderveen, MITRE; document number OG0067; 22 pages) | January 2023 | [mitre_og0067_uas_security_overview.pdf](uas_reports/mitre_og0067_uas_security_overview.pdf) |
| FAA ASSURE (UAS Center of Excellence) project A38, "UAS Cyber Security and Safety Literature Review" (114 pages; sponsored by the U.S. Department of Transportation) | v1.1, 2022-03-23 | [faa_assure_a38_literature_review.pdf](uas_reports/faa_assure_a38_literature_review.pdf) |
