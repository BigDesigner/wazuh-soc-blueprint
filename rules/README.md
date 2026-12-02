# Wazuh yerel kuralları

[local_rules.xml](local_rules.xml) Wazuh 4.14.10 yerleşik parent kuralları için hazırlanmıştır. Dosyayı `/var/ossec/etc/rules/` altında kurumun mevcut kurallarıyla aynı ID’leri kullanmayacak biçimde birleştirin. Dağıtımdan önce Wazuh rule test ile ID çakışması, parent zinciri ve hedef alert seviyesini kontrol edin. Staging’de güvenli örnek olaylarla Windows Security, System, Sysmon ve PowerShell kaynaklarını uçtan uca doğrulayın.

| Kural | Veri sözleşmesi |
|---|---|
| 100002 | JSON `integration: "misp"`, `ioc.matched: true`, boş olmayan `ioc.value`. Harici entegrasyon verisi güvenilir kaynakla sınırlanır. |
| 100100 | Sysmon 22, `win.eventdata.queryName`. TLD araştırma sinyali. |
| 100200 / 100201 / 100202 | 4698 / 7045 / 4697. Aynı kurulum için iki servis olayı görülebilir. |
| 100203 | Sysmon 12/13/14 ve Run/RunOnce anahtarı. |
| 100300 | 300 saniye içinde aynı `win.eventdata.ipAddress` için 50 başarısız Windows giriş olayı. Ölçüm agent bazındadır. |
| 100401–100406 | Seçili Windows/Sysmon görünürlüğü. Hacimli kanallar ve hassas alanlar için altyapı ve yetki testi gerekir. |
| 100500 / 100501 | Windows 1102 / 104 log temizleme uyarıları. SOC 06 üzerinden incelenir. |
| 100600 / 100601 | Kurtarma engelleme ve 60 saniyede 100 FIM değişikliği. SOC 04 üzerinden ayrı kanıtlarla incelenir. |

VirusTotal pozitif eşleşmesi Wazuh’un yerleşik 87105 kuralından gelir. MISP girdisini kaynak zaman damgası ve IOC geçmişiyle birlikte saklayın. Yetkili özel decoder’lar `threat_intel_positive` grubunu yalnızca teyit edilmiş eşleşmeye atamalı.

[Wazuh rule syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html) · [VirusTotal alerts](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/virus-total-integration.html)
