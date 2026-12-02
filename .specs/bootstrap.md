# Wazuh Dashboard kurulum ve kabul rehberi

## 1. Ortamı hazırla

Test referansı Wazuh Manager, Indexer ve Dashboard 4.14.10, Dashboard tabanı OpenSearch Dashboards 2.19.6. Wazuh bileşenlerinde aynı patch sürümünü kullanın. Üretim tenant’ından önce ayrı bir staging tenant’ında test edin. Import kullanıcısına Saved Objects yazma yetkisi, analist rollerine yalnızca gereken indeks ve tenant okuma yetkisi verin.

| Veri kaynağı | Kullanım | Kurulum veya kontrol |
|---|---|---|
| `wazuh-alerts-*` | SOC 00–08 olay verisi | Wazuh Manager ve Filebeat indexer akışı. Olay zamanı `timestamp`. |
| `wazuh-monitoring-*` | SOC 08 bağlantı örnekleri | Wazuh Dashboard monitoring ayarı. Güncel durum için Wazuh Agents ekranı. |
| `wazuh-states-vulnerabilities-*` | SOC 07 CVE–ajan–paket envanteri | Wazuh Vulnerability Detection ve inventory akışı. Filtre için olay zamanı kullanılmaz. |
| Windows Security / System | Kimlik, RDP, SMB, servis ve görev | Advanced Audit Policy, kullanıcı/grup yönetimi, logon, süreç ve paylaşım denetimi. 4688 için komut satırı kaydını ayrıca açın. |
| Sysmon / PowerShell | Kayıt defteri, DNS, süreç, script | [Agent örneğini](../config/agent-windows.example.xml) grup ayarına birleştirin. Sysmon config’inde ilgili olayları etkinleştirin. PowerShell script block logging açın. |
| FIM / SCA | Dosya değişiklikleri ve yapılandırma | Ajan politikalarını kurun ve Windows/Linux örneklerinden gelen ilk sinyali doğrulayın. |
| VPN / Firewall / MISP / Cloud | Kaynak yönü, dış ağ, TI ve bulut | Firewall için `rule.groups:firewall`, `data.destip`, `data.direction:outbound` veya `egress` üretin. MISP için [JSON alan sözleşmesini](../rules/README.md) kullanın. Kurum decoder’larına göre grupları uyarlayın. |
| Linux / macOS | Giriş ve sudo görünürlüğü | Ajan grubunda dağıtıma uygun auth/journald veya macOS log toplama yapılandırın. Platform bazlı kapsamı SOC 08 ve Wazuh Agents üzerinden doğrulayın. |

Security/System zaten toplanıyorsa aynı kanalı ikinci `localfile` olarak eklemeyin. Security logon, hesap, süreç, görev ve paylaşım denetimini GPO üzerinden açın. 4688, 4104 ve Sysmon 1 hacmini staging’de ölçün. Script/komut içeriği ile ağ ve kullanıcı verilerini rol ve saklama politikasıyla sınırlayın.

## 2. Site profilini ve zenginleştirmeyi hazırla

```sh
python scripts/build_dashboards.py --site config/site.json --output dashboards/exports/wazuh-soc-site.ndjson
```

`config/site.json` dosyasını [örnekten](../config/site.example.json) çoğaltın. İç ağların tamamını, VPN ağlarını ve ayrıcalıklı grup SID’lerini girin. Eşik varsayılanı kritik seviye 12 ve yüksek seviye 10–11. `vpn_networks` boşsa VPN panelleri yalnızca doğrulanmış `soc.source_zone:vpn` etiketini arar. Kuruma özel çıktı hassas ağ ayrıntılarını içerir. Özel paketi sürüm arşivine yüklemeden önce kurum kurallarına göre taşıyın.

1. [Pipeline gövdesini](../config/alerts-soc-pipeline.json) `PUT _ingest/pipeline/wazuh-soc-context` ile staging’de kaydedin. `_simulate?verbose=true` ile Windows 4688, 4624, Sysmon 22 ve firewall örneklerini çalıştırın. Her işlemde `success` ve beklenen `soc.*` alanlarını kontrol edin.
2. [Mapping gövdesini](../config/alerts-soc-mapping.json) bir staging alert indeksinde `PUT <test-alerts-index>/_mapping` ile doğrulayın. Sonraki indeksler için bağımsız bir yüksek öncelikli şablon oluşturmadan, Wazuh’un etkin alert şablonuna bu alanları birleştirin. Mevcut eşleme ve ayarları yedekleyin.
3. Etkin yazma şablonuna `index.final_pipeline` eklemeden önce varsa mevcut final pipeline ile birleştirme stratejisini doğrulayın. Yeni kayıtlar için seçili staging indeksinde çalıştırın. Mevcut verinin tarihsel boşluğu için gerekirse ayrı hedefe kontrollü yeniden indeksleme planlayın.
4. `python scripts/check_sources.py --url https://INDEXER:9200 --ca /path/to/root-ca.pem --site config/site.json --verify-queries` komutunu okuma rolüyle çalıştırın. Kimlik bilgileri `SOC_INDEXER_USER` ve `SOC_INDEXER_PASSWORD` ortam değişkenlerinden alınır. Kaynak veya alan uyumsuzluğu çıkış kodu 1 üretir. Kaynak sayısı sıfırsa veri beklentisini, toplama penceresini ve dashboard tenant yetkilerini birlikte kontrol edin.

IP sınıflandırması OpenSearch IP alanlarına, özel adres aralıklarına ve site CIDR listesine dayanır. NAT ve VPN çıkış senaryolarında bağlantı kaydıyla teyit edin. Müşteri IP’lerinin coğrafi konumu veya kötü niyeti bu sorgulardan çıkarılmaz.

## 3. Dashboard’ları içe aktar

1. Staging tenant’ında **Dashboard management → Saved objects → Import** ekranını açın. Varsayılan veya siteye özel NDJSON dosyasını seçin. İlk testte **Request action on conflict** kullanın.
2. 9 dashboard, 69 veri paneli, 9 gezinme paneli ve 3 veri görünümü olan 90 nesne içe aktarılır. Aynı tenant’ta sürüm güncellemesi için aynı kimliklerle üzerine yazın. Özel linklerin kimlikleri sabit olduğundan **Create new copies** kullanıldığında menü yeni kopyalara kendiliğinden yönlenmez.
3. SOC 00 ekranını açın. Kartlar, grafikler ve ham olay tabloları hata vermeden yüklenmeli. Telemetri ve zafiyet kaynakları hiç oluşturulmadıysa ilgili paneller veri kaynağı hatası gösterebilir. Zenginleştirme alanı veya belirli olay kaynağı eksikse sıfır sonuç veya boş sütun beklenir. Staging verisiyle doğrulanan her kaynak için durumu kabul kaydına ekleyin.
4. Kaynak eşlemesi kuruma özel ise üç SOC index pattern kaydını düzenleyin ve alanları yenileyin. Çalışan kaynakla bir örnek olayın dashboard, ham olay tablosu ve Discover arasında aynı `id` ile izlenebildiğini doğrulayın.
5. Kabulden sonra üretim tenant’ındaki mevcut ilgili nesneleri ilişkileriyle dışa aktarın. Site paketi import edilince analist rolleriyle tekrar smoke test yapın. Geri alma için önceki export’u aynı kimliklerle geri içe aktarın. İlk kurulum geri alınırken yalnızca `wazuh-soc-` kimlikli paketin nesnelerini hedefleyin.

[Wazuh dashboard oluşturma](https://documentation.wazuh.com/current/user-manual/wazuh-dashboard/creating-custom-dashboards.html) · [Saved Objects](https://docs.opensearch.org/latest/dashboards/management/saved-objects/) · [Ingest pipeline](https://docs.opensearch.org/latest/api-reference/ingest-apis/ingest-pipelines/)

## İşletim bağlantıları

- Yerel kural kurulumu ve doğrulaması [Kurallar](../rules/README.md).
- Test, saklama ve geri yükleme [ISM](../ilm/Index-Lifecycle-Policy.md).
- Bildirim ve kanal testi [Slack kurulumu](../slack-alerts/Slack-Webhooks-Template.md).
