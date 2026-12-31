# Citation Check — normalization-transfer paper

Date: 2026-12-31 (PT)

## Correction of the earlier verification claim

Earlier versions of this file said that every reference had been verified ("Every entry in refs.bib has been verified ..." and "All 33 entries are cited in paper.tex"), and the study README described the references as "30/30 verified references". **That claim was wrong.**

The owner ran the paper through VerifyCites (report generated 2026-12-31 12:24, browser local time). The report flagged three entries whose DOI resolved to a different paper:

| Key | What refs.bib said | What the DOI in refs.bib resolved to |
|---|---|---|
| herath2021evasion | Herath, Yang, Yan; DOI 10.1145/3422337.3447838 | Salmani and Barker, "Don't fool yourself with Forward Privacy ..." |
| lu2023blackbox | Lu, Zhang, Li, Zhang; Information Sciences 632, 696–712; DOI 10.1016/j.ins.2023.03.045 | Ju, Wei, Li, "Distributed fault estimation over sensor networks ..." |
| aarlog2025 | Li, Li, Chen, Fei; Computer Networks 257, 110952; DOI 10.1016/j.comnet.2024.110952 | Hu et al., "A comparative measurement study of cross-layer 5G performance ..." |

The three papers exist. Their correct records, confirmed on Crossref:

- herath2021evasion: DOI 10.1145/3422337.3447833, CODASPY 2021, pp. 29–40, J. Dinal Herath, Ping Yang, Guanhua Yan.
- lu2023blackbox: DOI 10.1016/j.ins.2022.11.007, Information Sciences 619, 249–262 (2023), Siyang Lu, Mingquan Wang, Dongdong Wang, Xiang Wei, Sizhe Xiao, Zhiwei Wang, Ningning Han, Liqiang Wang.
- aarlog2025: DOI 10.1016/j.comnet.2025.111471, Computer Networks 269, 111471 (2025), Jiahao Wu, Sanfeng Zhang, Hongxian Liu, Wang Yang.

A fourth error was not in the VerifyCites report but was found while regenerating the bibliography: **uetz2024amides** (AMIDES, USENIX Security 2024) listed the authors as Uetz, Hemminghaus, Hackländer, Schlipper, Henze and pages 5665–5682. The USENIX proceedings page lists Rafael Uetz, Marco Herzog, Louis Hackländer, Simon Schwarz, Martin Henze, and pages 5179–5196. The old entry also wrote the umlaut as {"a}, which rendered as a quotation mark.

**LogAnomaly (meng2019loganomaly).** The VerifyCites report marked its authors as a partial match and showed 8 names (Meng ... Ruizhi Zhang). The Crossref record, the IJCAI proceedings page, the published IJCAI PDF and Semantic Scholar all list **11 authors**: Weibin Meng, Ying Liu, Yichen Zhu, Shenglin Zhang, Dan Pei, Yuqing Liu, Yihao Chen, Ruizhi Zhang, Shimin Tao, Pei Sun, Rong Zhou. The bibliography already had these 11 authors, so this entry was not changed. The 8-name list appears to be a truncated display in the report.

Note: an earlier machine-generated file, verified_citations.json (kept with the local working copy, not in this repository), already contained the correct DOIs and authors for the three entries above. The refs.bib committed to the repository did not match it. The earlier verification therefore did not check the bibliography that was actually shipped.

## What changed in the process

1. refs_sources.json maps each citation key to a registry identifier only (DOI, proceedings URL, GitHub repository plus pinned commit, or zbMATH ID). It contains no author, title or venue text.
2. generate_refs.py fetches each record and writes refs.bib. Crossref records are read by DOI; USENIX papers from the USENIX proceedings page metadata (the 2001 paper from the USENIX legacy abstract page); GitHub @misc entries from the GitHub API (repository URL, description, owner, pinned commit) with the accessed date 2026-12-31; Holm 1979, which has no DOI in Crossref, from zbMATH (Zbl 0402.62058). No author list is typed by hand. Citation keys are unchanged.
3. check_refs.py re-fetches the record for every entry. For entries with a DOI it uses the DOI written in refs.bib. It compares title (Crossref title plus subtitle), all authors (family names, order and count), year, venue, DOI, and pages where the registry gives them. For GitHub entries it checks the URL, the pinned commit and the presence of an accessed date. It exits non-zero on any mismatch.

Result on the regenerated refs.bib: **33 entries checked, 0 mismatches** (see check_refs.log). Run on the previous refs.bib, the same checker reports 13 entries with mismatches, including the four wrong-record or wrong-author entries above; the other flags on the old file are venue strings that differ from the registry's container title (for example an added "(SOSP)") and GitHub entries without a full commit or accessed date.

Limits of this check: it verifies that each bibliography entry matches its registry record. It does not judge whether a sentence in the paper is supported by the cited work; that was checked separately below. Crossref gives abbreviated given names for some older records (Christodorescu et al. 2005, Efron 1979, Herath 2021); family names, order and count are unaffected. DBLP could not be queried from this machine because it returned a bot-check page.

## In-text claims

The only passage that characterizes the four corrected papers and AMIDES is in Section 2.1. It previously read: "Prior work studied evasion against SIEM rules [AMIDES] and adversarial attacks against log AD [Herath, Lu, AAR-Log] separately, as well as protocol normalization for NIDS [Handley] and PowerShell AST deobfuscation [Hendler, Chai]."

Checked against the sources:

- Herath, Yang, Yan (CODASPY 2021): the abstract and paper describe LAM, a real-time evasion attack that perturbs streaming logs to evade DeepLog and an autoencoder-based detector. The grouping "adversarial attacks against log AD" is accurate.
- Lu et al. (Information Sciences 2023): the abstract proposes two black-box attackers, attention-based and gradient-based, against MLP, autoencoder and DeepLog log anomaly detectors. Accurate as an adversarial attack on log AD.
- AAR-Log, Wu et al. (Computer Networks 2025): the abstract proposes a defense, an adversarial-resilient log anomaly detection framework using feature integration, ensemble learning and adversarial training. It studies adversarial evasion attacks as the threat, but it is not itself an attack paper. Grouping it under "adversarial attacks against log AD" was imprecise.
- AMIDES, Uetz et al. (USENIX Security 2024): the abstract shows that adversaries can evade almost half of a set of widespread SIEM detection rules and proposes adaptive misuse detection to discover such evasions. "Evasion against SIEM rules" is accurate.
- Hendler, Kels, Rubin (ASIACCS 2018): the abstract describes NLP and character-level CNN detectors for malicious PowerShell commands and notes that such commands can be encoded and obfuscated. It is not an AST deobfuscation paper, so citing it for "PowerShell AST deobfuscation" was inaccurate. Chai et al. (DSN 2022) is AST-based PowerShell deobfuscation.

The sentence was rewritten to separate attacks from defenses and to describe Hendler et al. as detection of malicious and obfuscated PowerShell commands. No other sentence cites Herath, Lu, AAR-Log or AMIDES. The paper has no separate related-work or novelty paragraph beyond Section 2.1.

## Registry record per entry

| Key | Registry used | Checker result |
|---|---|---|
| oliner2007supercomputers | Crossref DOI 10.1109/DSN.2007.103 | OK |
| zhu2023loghub | Crossref DOI 10.1109/ISSRE59848.2023.00071 | OK |
| xu2009detecting | Crossref DOI 10.1145/1629575.1629587 | OK |
| du2017deeplog | Crossref DOI 10.1145/3133956.3134015 | OK |
| he2017drain | Crossref DOI 10.1109/ICWS.2017.13 | OK |
| meng2019loganomaly | Crossref DOI 10.24963/ijcai.2019/658 | OK |
| zhang2019logrobust | Crossref DOI 10.1145/3338906.3338931 | OK |
| guo2021logbert | Crossref DOI 10.1109/IJCNN52387.2021.9534113 | OK |
| le2021neurallog | Crossref DOI 10.1109/ASE51524.2021.9678773 | OK |
| le2022log | Crossref DOI 10.1145/3510003.3510155 | OK |
| lu2023blackbox | Crossref DOI 10.1016/j.ins.2022.11.007 | OK |
| aarlog2025 | Crossref DOI 10.1016/j.comnet.2025.111471 | OK |
| uetz2024amides | USENIX https://www.usenix.org/conference/usenixsecurity24/presentation/uetz | OK |
| handley2001normalization | USENIX legacy https://www.usenix.org/legacy/publications/library/proceedings/sec01/handley.html | OK |
| christodorescu2005norm | Crossref DOI 10.1109/SP.2005.20 | OK |
| hendler2018powershell | Crossref DOI 10.1145/3196494.3196511 | OK |
| liu2008isolation | Crossref DOI 10.1109/ICDM.2008.17 | OK |
| sommer2010outside | Crossref DOI 10.1109/SP.2010.25 | OK |
| wilson1927probable | Crossref DOI 10.1080/01621459.1927.10502953 | OK |
| efron1979bootstrap | Crossref DOI 10.1214/aos/1176344552 | OK |
| herath2021evasion | Crossref DOI 10.1145/3422337.3447833 | OK |
| bohannon2017invoke | GitHub danielbohannon/Invoke-Obfuscation @ f20e7f8 | OK |
| bohannon2018dosfuscation | GitHub danielbohannon/Invoke-DOSfuscation @ 6260f5b | OK |
| otrf2020securitydatasets | GitHub OTRF/Security-Datasets @ d9d40ef | OK |
| splunk2020attackdata | GitHub splunk/attack_data @ 5950536 | OK |
| sigmahq2024sigma | GitHub SigmaHQ/sigma @ a75d8c6 | OK |
| lin2016logcluster | Crossref DOI 10.1145/2889160.2889232 | OK |
| he2016loglizer | Crossref DOI 10.1109/ISSRE.2016.21 | OK |
| boucher2022bad | Crossref DOI 10.1109/SP46214.2022.9833641 | OK |
| arp2022dos | USENIX https://www.usenix.org/conference/usenixsecurity22/presentation/arp | OK |
| vigna2004mutant | Crossref DOI 10.1145/1030083.1030088 | OK |
| chai2022deobfuscation | Crossref DOI 10.1109/DSN53405.2022.00039 | OK |
| holm1979simple | zbMATH 3624650 | OK |

The checker output is saved in check_refs.log. Seven entries in refs.bib (logrobust, logbert, neurallog, christodorescu, loglizer, mutant, holm) are not cited in the current paper.tex, so BibTeX does not print them; they are still checked.
