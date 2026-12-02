# Wazuh SOC Blueprint · Analiz ve tamamlanma planı

- **İnceleme tarihi** 2 Aralık 2026
- **Başlangıç** `1605b0b` ve çalışma alanındaki SOC 06 komut uzunluğu taslağı
- **Hedef** Wazuh 4.14.10 / OpenSearch Dashboards 2.19.6

İnceleme öncesi depo 6 dashboard belgesi, 34 panel taslağı, 6 özel Wazuh kuralı ve uygulamaya dönüştürülmemiş bir import rehberi içeriyordu. Bu çalışma 9 dashboard, 69 veri paneli, 9 gezinme paneli ve 3 veri görünümünü tek NDJSON paketinde birleştirdi.

## Dashboard sırası ve kullanım

| Sıra | İlk karar | Kanıt / sonraki durak |
|---|---|---|
| 00 | Kritik uyarı var mı ve hangi varlıkta? | Kritik kuyruk → ilgili konu ekranı |
| 01 | Yoğun giriş hatası ve ardından başarı var mı? | Zaman, hesap etki alanı, kaynak IP ve hedef üzerinden olay sırası |
| 02 | RDP internetten mi, VPN’den mi, iç ağdan mı? | IP sınıflandırması → RDP ham satırları → VPN oturum kaydı |
| 03 | Hangi ayrıcalıklı SID değişti, kim yaptı ve kimi etkiledi? | Aktör, grup, üye ve oturum kimliği |
| 04 | Kalıcılık veya yanal hareket için hangi kayıt var? | Paylaşım erişimi, görev, servis, Registry ve FIM |
| 05 | Hangi IOC pozitif ve hangi kaynakta? | Kaynak zaman damgası, vaka bilgisi ve ağ/DNS ipucu |
| 06 | Uç noktada hangi işlem veya script görüldü? | Sağlayıcıya özel kayıt, process GUID, komut ve event tipi |
| 07 | Hangi varlıkların kritik zafiyet veya kontrol bulgusu var? | CVE, paket, varlık ve SCA |
| 08 | Ekrandaki sıfır değeri okumak için kaynak sağlıklı mı? | Ajan durumu, indeks eşlemesi, kaynak tazeliği ve toplama örneği |

## Doğrulanan başlangıç sorunları

| Öncelik | Başlangıçtaki belirti | Depoda yapılan değişiklik |
|---|---|---|
| P0 | İçe aktarılabilir dosya yoktu. Rehber tek satır JSON zarfını NDJSON örneği kabul ediyordu. | Nesne başına satır, sabit kimlik ve referanslarla tek paket. Kod, referans grafiği ve grid testleri eklendi. |
| P0 | Wazuh 61614/61615 task/service diye kullanılıyordu. Üretici kurallarında bunlar Sysmon 12/13. | 4698 → 60228, 7045 → 61138, 4697 → Security olay seçimi. Registry kuralları ayrı. |
| P0 | RDP başarısızlık paneli tüm 4625’leri sayıyor, timeline başlığı iki sonuç gösterirken sorgu yalnızca başarılıyı alıyordu. | Windows Security ve LogonType 10 ile filtre, başarı/hata timeline’ı ve ham olay kanıtı. |
| P0 | D3 admin paneli tüm güvenlik gruplarını sayıyor, hedef grubu eklenen kullanıcı diye gösteriyordu. Kaynak IP paneli IP’nin olmadığı olayları eliyordu. | SID profili, aktör/grup/üye alanlarının ayrımı, aynı hostta 4672–4624 oturum kimliği araştırması. |
| P0 | Komut uzunluğu için tanımlanmamış alan ve DQL’de desteklenmeyen regex taslağı vardı. 4688 ile Sysmon 1, Sysmon 8 ile 25 aynı alanları varsayıyordu. | Sayısal ingest alanı, 500 sınırı ve kaynak bazlı süreç / tamper / thread satırları. |
| P1 | Giriş sonuçlarını `rule.groups` ile toplama zaman sırası kanıtlamıyordu. Kural 100300 yanlış IP alanı varsayıyordu. | Ham 4624/4625 sırası, hesap etki alanı ve kaynak filtreleri. Aynı dinamik Windows IP alanını kullanan 50/300 s kuralı. |
| P1 | Type 3, SMB ile eş tutuluyordu. NTLM kimlik doğrulama sonucu doğrudan saldırı sayılıyordu. | SMB 5140/5145 olayları ayrı, LT3 trendi ve NTLM bağlamı ayrı. |
| P1 | Dış IP filtresi RFC1918’in yalnızca bir 172 bloğunu hariç tutuyor, public IPv6’nın bir bölümünü eliyor ve firewall yönünü kullanmıyordu. | Alan tipi IP, site ağları ve özel kullanım aralıkları, gerçek egress yönü. |
| P1 | Pozitif TI ve “entegrasyon çalıştı” ayrımı yoktu. DNS kuralı ile panel alanları farklıydı. Hash tablosu bağımsız `file.*` alanları varsayıyordu. | VirusTotal 87105 ve açık MISP kontratı. Sysmon DNS eşlemesi ve bilinen VirusTotal/FIM sütunları. |
| P1 | ISM günlük indekslere rollover uyguluyordu ve alias kurulumu yoktu. Slack örneği bir webhook ile çok kanal ve throttling vaat ediyordu. | Günlük indeks saklama politikası ve gerçek bildirim yolları. Riskli işlemler için staging kabulü. |
| P1 | Toplu rapor olay ve saldırı sayısı gibi okunabiliyordu. Zafiyet, sağlık ve gezinme ekranları yoktu. | Uyarı / vaka / envanter ayrımı. Kritik kuyruk, zafiyet görünümü, telemetri, ortak menü. |
| P2 | Eski analiz, tekrar envanteri, README ve ATT&CK matrisi farklı dashboard sayıları ve eski eşlemeler içeriyordu. | Ortak katalog, güncel dokümanlar ve test edilen ayrık panel amaçları. |

D1/D2 4625 ortak kaynağını farklı kapsamlarla okur. RDP public sayaç ve ham satırları aynı sorguyu iki işlev için kullanır. D4 FIM tablosu ve trendi de benzer biçimde birbirini tamamlar. [Tekrar kayıtları](../../.specs/boundary-conditions.md)

Teknik karşılaştırma kaynakları [OpenSearch DQL](https://docs.opensearch.org/latest/dashboards/dql/), [Wazuh Sysmon kuralları](https://raw.githubusercontent.com/wazuh/wazuh/v4.14.10/ruleset/rules/0595-win-sysmon_rules.xml), [Windows 4732](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732), [Windows 4688](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688), [VirusTotal](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/virus-total-integration.html) ve [IANA IPv4/IPv6 kayıtları](https://www.iana.org/assignments/iana-ipv4-special-registry/) [IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/).

## Sürüm kabul kapıları

| Sıra | Sorumlu rol | Çıkış kriteri |
|---|---|---|
| 1. Depo ve paket | SOC mühendisliği | Derleme fark üretmez. 9 dashboard ve 90 nesnenin referansları çözülür. Paneller örtüşmez. Yerel testler ve `git diff --check` geçer. |
| 2. Platform smoke testi | SIEM platform sahibi | İzole OpenSearch 2.19.6 çalışmasında ingest script derlenir, her filtre gerçek sorgu motorundan geçer, sınır senaryoları beklenen belgeyi döndürür, Saved Objects API 90 nesneyi hatasız alır. |
| 3. Toplama ve eşleme | Windows/Linux, ağ, bulut ve Wazuh sahipleri | Manager’da gerçek kural zinciri, site ağları ve grup SID’leri, 4624/4625, 4672, 4732, SMB, Sysmon, 4104, FIM, SCA, CVE ve beklenen harici kaynakların en az bir pozitif ve bir negatif örneği doğrulanır. 499/500 komut uzunluğu ve IPv4/IPv6 iç/dış sınırları teyit edilir. |
| 4. Analist uçtan uca | SOC Tier 1/2 | 9 ekran analist rolünde açılır. 24 saat ve daraltılmış zaman aralıkları doğru çalışır. Menü, tablo, filtre, olaydan Discover’a geçiş ve kaynak yok/boş ekranı kontrol edilir. 24 saat sorgularının p95 hedefi ortam sahibiyle ölçülür. |
| 5. Operasyon ve geri dönüş | SOC lead ve platform sahibi | Bildirimler doğru kanala tek gider. Saklama/snapshot geri yükleme denemesi ve kaydedilmiş nesne geri alma doğrulanır. Kritik olay için vaka, sahip, SLA ve izolasyon geri alma testi tamamlanır. |
| 6. Yayın | Değişiklik sahibi | Kurum site paketi ve kabul sonuçları arşivlenir. Wazuh sürümü, indeksler, RBAC, kaynak sahipleri ve her telemetri boşluğunun durumu kaydedilir. |

**Yerel kanıt** Statik testler, deterministik dosyalar, XML/JSON ve referans kontrolleri çalıştırıldı. Bu çalışma alanında Wazuh Manager, Indexer ve Dashboard uçları bulunmadığından canlı import, chart render, kural eşleşmesi ve gerçek veri kabulü henüz doğrulanamadı. İzole platform kontrolleri CI’da, hedef platform kapıları [kurulum rehberinde](../../.specs/bootstrap.md) tarif edilir.

**Kapsam** Windows ana algılama profili ve Wazuh’a gelen Linux/macOS, firewall, bulut ve TI sinyalleri. Kurumun vaka yönetimi, IdP, EDR, ağ ve bulut ürününe ait kesin alan eşlemeleri saha konfigürasyonuna bağlıdır. ATT&CK stratejileri ayrı testlerle genişletilir. T1486 için FIM hacmi, T1550.002 için NTLM ve T1071 için DNS/egress araştırma sinyalleri vardır. Teyit akışı [matriste](../../mitre/MITRE-Coverage-Matrix.md) tanımlı.

## Birleştirme

Ana dalın DQL standardı, Sentinel dizin düzeni ve 100500/100501/100600/100601 kuralları korunarak import paketiyle birleştirildi. DQL karşılaştırmaları REST ön kontrolünde sorgu motoruna uygun biçime dönüştürülür. Asıl DQL ayrıştırıcısı ve görseller staging arayüzünde doğrulanır.
