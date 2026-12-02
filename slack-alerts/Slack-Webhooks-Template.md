# Wazuh Slack bildirimleri

Wazuh’un yerleşik Slack entegrasyonu, minimum kural seviyesine göre bir SOC webhook’una bildirim gönderir. Entegrasyonu mevcut `ossec.conf` dosyasına birleştirin.

```xml
<integration>
  <name>slack</name>
  <hook_url>https://hooks.slack.com/services/WORKSPACE/APP/SECRET</hook_url>
  <level>12</level>
  <alert_format>json</alert_format>
</integration>
```

- Webhook’u sır deposundan Manager’a sağlayın. Depoda ve terminal çıktısında gerçek URL kullanmayın. `alert_format` JSON girdiyi seçer. Gönderim sıklığı entegrasyon veya alarm kanalı ayarıyla yönetilir.
- 10–11 ve 12+ için ayrı kanallar gerekiyorsa seviye aralıklarını ayrı OpenSearch Alerting monitor/trigger’larında tanımlayın. Yüksek ve kritik aralıkları örtüşmeyecek şekilde ayarlayın. Aynı alarmları ayrıca yerleşik Slack’ten göndermeyi kapatarak çift bildirimleri önleyin.
- Bir kritik örnek alarmın yalnızca doğru kanala ulaştığını doğrulayın. Alarmda politika sahibinin izin verdiği kadar olay bilgisi kullanın. Kanıt bağlantısı için doğrulanmış `id`, agent ve olay zamanını kullanın. Komut satırı, script içeriği, parola/token veya ham log paylaşmayın.
- Sağlık denetiminde erişim iptali, geçici Slack kesintisi ve tekrar bildirim davranışını kayıt altına alın. Operasyon onayı için [müdahale runbook’u](../runbooks/Incident-Response-Runbook.md) geçerlidir.

[Wazuh integration](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/integration.html) · [Slack incoming webhooks](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/)
