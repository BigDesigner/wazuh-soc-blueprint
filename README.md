# Wazuh SOC Blueprint

Wazuh 4.14 için içe aktarılabilir SOC çalışma alanı. Paket, 9 ekran ve 69 veri paneli içerir. Varsayılan olay penceresi son 24 saattir. Ekranlar kritik uyarı kuyruğundan kanıt kaydına, zafiyet envanterine ve telemetri sağlığına geçiş sağlar.

## Kurulum

1. [Kurulum ve kabul rehberini](.specs/bootstrap.md) izleyerek veri kaynaklarını, site profilini ve yetkileri hazırlayın.
2. Deneme tenant’ında [wazuh-soc.ndjson](dashboards/exports/wazuh-soc.ndjson) dosyasını Saved Objects ekranından içe aktarın. Kurum ağları, VPN adres havuzları ve ayrıcalıklı grup SID’leri için siteye özel paket üretin.
3. Dashboard listesinden **SOC 00 | SOC Genel Bakış** ekranını açın. İlk hesaplamaları Telemetri ekranındaki kaynak durumuyla birlikte okuyun.
4. [Operasyon kabul tablosunu](.memory-bank/audits/dashboard-suite-analysis.md#sürüm-kabul-kapıları) gerçek kaynaklarla tamamlayın.

Referans sürüm Wazuh 4.14.10 ve OpenSearch Dashboards 2.19.6. Yerel doğrulama kaydı ve ortam bazında kalan adımlar [proje analizinde](.memory-bank/audits/dashboard-suite-analysis.md) bulunur.

## Analist ekranları

| Sıra | Ekran | İlk bakılacak alan |
|---|---|---|
| 00 | [SOC Genel Bakış](dashboards/SOC-Dashboard-0-Overview.md) | Kritik kuyruk, etkilenen varlık ve trend |
| 01 | [Kimlik Doğrulama](dashboards/SOC-Dashboard-1.md) | Giriş eşiği, kaynak, hesap, zaman sırası |
| 02 | [RDP ve Uzak Erişim](dashboards/SOC-Dashboard-2-RDP-Deep.md) | İnternet sinyali, başarı/hata, VPN ve iç ağ |
| 03 | [Ayrıcalıklar ve Hesap Değişiklikleri](dashboards/SOC-Dashboard-3-Privilege-Escalation.md) | Ayrıcalıklı SID, aktör, üye ve oturum |
| 04 | [Kalıcılık, Yanal Hareket ve FIM](dashboards/SOC-Dashboard-4-Persistence.md) | SMB paylaşımı, görev, servis ve dosya değişiklikleri |
| 05 | [Tehdit İstihbaratı, Ağ ve DNS](dashboards/SOC-Dashboard-5-Threat-Intel-IOC.md) | Pozitif IOC, zararlı kayıtları ve araştırma ipuçları |
| 06 | [Süreç ve Uç Nokta](dashboards/SOC-Dashboard-6-Execution-Process.md) | PowerShell, süreç, LSASS, Sysmon ve log temizleme |
| 07 | [Zafiyet ve Uyumluluk](dashboards/SOC-Dashboard-7-Exposure.md) | Kritik CVE bulguları, SCA ve kontrol etiketleri |
| 08 | [Telemetri Sağlığı](dashboards/SOC-Dashboard-8-Telemetry.md) | Ajan örnekleri, kaynak tazeliği ve veri kapsamı |

## İşletim

- [Sentinel çalışma kuralları](.specs/constitution.md), [panel kayıt defteri](.specs/boundary-conditions.md) ve [iş listesi](.tasks/pipeline.md)

- [Wazuh kuralları ve agent ayarları](rules/README.md)
- [Olay müdahalesi](runbooks/Incident-Response-Runbook.md), [brute force](runbooks/Brute-Force-Runbook.md) ve [ayrıcalık](runbooks/Privilege-Escalation-Runbook.md)
- [Slack bildirimleri](slack-alerts/Slack-Webhooks-Template.md) ve [index saklama politikası](ilm/Index-Lifecycle-Policy.md)
- [ATT&CK eşlemeleri](mitre/MITRE-Coverage-Matrix.md) ve [sürüm notları](CHANGELOG.md)

## Geliştirme

```sh
python scripts/build_dashboards.py --with-docs
python scripts/build_dashboards.py --with-docs --check
python -m unittest discover -s tests -v
```

MIT lisansı. [Lisans](LICENSE)
