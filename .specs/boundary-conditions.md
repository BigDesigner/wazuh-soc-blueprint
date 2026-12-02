# Boundary Conditions & Overlap Prevention

**Scope:** Wazuh SOC Blueprint  
**Standard Version:** 1.1.0  
**Status:** Enforced  

---

## 1. Detection Engineering Boundaries & Constraints

### 1.1 Rule ID Allocation
- Standard Wazuh core rules occupy IDs `1` to `99999`.
- All custom rules in `rules/local_rules.xml` MUST be allocated in the private namespace:
  - `100000–100099`: Threat Intelligence & External Feeds (VirusTotal, MISP, URLhaus)
  - `100100–100199`: DNS & C2 Watchlist Monitoring
  - `100200–100299`: Persistence & Service/Task Creation
  - `100300–100399`: Authentication Abuse & Brute-Force Frequency Thresholds
  - `100400–100499`: Process & Execution Anomalies (Sysmon/LOLBAS)
  - `100500–100599`: Defense Evasion & Indicator Removal (T1070.001)
  - `100600–100699`: Impact & Ransomware Invalidation (T1486, T1490)

### 1.2 Windows Auditing & Sysmon Prerequisites
- Advanced Audit Policy Configuration (GPO) must be active for Event IDs:
  - Account Logon: 4624, 4625
  - Privilege Use: 4672
  - Account Management: 4720, 4728, 4732, 4738, 4756
  - Detailed Tracking: 4688 (with Command Line Process Auditing enabled)
  - System Events: 7045 (Service Creation), 4698 (Scheduled Task Creation)
- Sysmon is mandatory for:
  - Event ID 1 (Process Create)
  - Event ID 8 (CreateRemoteThread / Injection)
  - Event ID 10 (ProcessAccess / LSASS)
  - Event ID 25 (ProcessTampering / Injection)

### 1.3 Network Scope & RFC1918 Boundaries
- Internal networks: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`.
- Production VPN subnet baseline: `10.212.134.200–210`, `fdff:ffff*`.
- Direct public IP access to RDP (3389) or SMB (445) is treated as a **Tripwire (Expected: 0)**.

---

## 2. Panel Overlap Governance & Taxonomy

An overlap occurs when two or more panels analyze identical log datasets:

| Overlap Type | Technical Criteria | Required Agent Action |
|---|---|---|
| **Full Overlap (Tam Çakışma)** | Identical DQL + Identical Visualization + Identical Bucket | ❌ Prohibited. Remove one or reject the proposal. |
| **Partial Overlap (Kısmi Çakışma)** | Identical DQL base, but differing Visualization or Bucket hierarchy | ⚠️ Justify differentiation; add cross-reference note. |
| **Logical Overlap (Mantıksal Çakışma)** | Differing DQL queries answering the identical investigative security question | ⚠️ Justify; consider merging or consolidating. |
| **Complementary (Tamamlayıcı)** | Shared data source providing orthogonal analytical perspectives (e.g. Trend vs Ranking) | ✅ Permitted. Must link via SOC Notes `Correlate with:`. |

---

## 3. Panel örtüşmesi ve kayıt defteri
Karşılaştırma için kaynak indeks, DQL filtresi, zaman penceresi, görselleştirme, alanlar ve ölçümü birlikte kullanın. Aynı işlevi tekrar eden paneli tek ekranda tutun. Aynı veriye cevap veren KPI ve işlem kanıtı panelini analist gerekçesi varsa bağlayın.

| Ortak kaynak | Paylaşım kararı |
|---|---|
| Windows 4625 | SOC 01 genel kimlik doğrulama, SOC 02 LogonType 10 ile RDP. Başarısız RDP, Windows başarısız girişlerin alt kümesidir. |
| RDP internet kaynaklı oturum | SOC 02 sayaç ve ham kanıt. Aynı sorgu, iki ayrı analist adımı. |
| Windows 4624 | SOC 01 zaman sıralı kimlik kanıtı, SOC 02 yalnızca RDP, SOC 03 oturum kimliği birleşimi, SOC 04 LogonType 3 ve NTLM. |
| FIM | SOC 04 ham kanıt ve 5 dakikalık hacim. SOC 08 kaynak kapsamı doğrulaması. |
| VirusTotal pozitif | SOC 05 pozitif IOC satırları ile zararlı yazılım kanıtı kesişebilir. IOC görünümü başka kaynakları da kapsar. Olayı `id` ile tekilleştirin. |
| ATT&CK etiketleri | SOC 05 teknik hacmi. Her teknik kovası bağımsız sayılır. Çoklu etiketli belge kovalar arasında tekrar edebilir. |

Tam panel kataloğu [scripts/catalog.py](../scripts/catalog.py) içindedir. Testler aynı kaynak, sorgu, görselleştirme, alanlar, pencere ve ölçüm kombinasyonunun ikinci kez tanımlanmasını engeller.
