# SOC panellerinde tekrar kontrolü

Karşılaştırma için kaynak indeks, Lucene filtresi, zaman penceresi, görselleştirme, alanlar ve ölçümü birlikte kullanın. Aynı işlevi tekrar eden paneli tek ekranda tutun. Aynı veriye cevap veren KPI ve işlem kanıtı panelini analist gerekçesi varsa bağlayın.

| Ortak kaynak | Paylaşım kararı |
|---|---|
| Windows 4625 | SOC 01 genel kimlik doğrulama, SOC 02 LogonType 10 ile RDP. Başarısız RDP, Windows başarısız girişlerin alt kümesidir. |
| RDP internet kaynaklı oturum | SOC 02 sayaç ve ham kanıt. Aynı sorgu, iki ayrı analist adımı. |
| Windows 4624 | SOC 01 zaman sıralı kimlik kanıtı, SOC 02 yalnızca RDP, SOC 03 oturum kimliği birleşimi, SOC 04 LogonType 3 ve NTLM. |
| FIM | SOC 04 ham kanıt ve 5 dakikalık hacim. SOC 08 kaynak kapsamı doğrulaması. |
| VirusTotal pozitif | SOC 05 pozitif IOC satırları ile zararlı yazılım kanıtı kesişebilir. IOC görünümü başka kaynakları da kapsar. Olayı `id` ile tekilleştirin. |
| ATT&CK etiketleri | SOC 05 teknik hacmi. Her teknik kovası bağımsız sayılır. Çoklu etiketli belge kovalar arasında tekrar edebilir. |

Tam panel kataloğu [scripts/catalog.py](../scripts/catalog.py) içindedir. Testler aynı kaynak, sorgu, görselleştirme, alanlar, pencere ve ölçüm kombinasyonunun ikinci kez tanımlanmasını engeller.
