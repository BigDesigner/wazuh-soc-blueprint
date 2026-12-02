# Wazuh alert indekslerinde saklama politikası

[ISM politikası](../config/alerts-retention.json), Wazuh’un günlük `wazuh-alerts-4.x-*` indekslerini oluşumdan 90 gün sonra silmek üzere tasarlanmıştır. Saklama süresini sözleşme, olay delili ve denetim ihtiyaçlarına göre ortam sahibi belirler. `wazuh-monitoring-*`, zafiyet envanteri ve diğer sistem indekslerinin saklaması ayrı yönetilir.

1. Yetkili staging ortamında gövdeyi `PUT _plugins/_ism/policies/wazuh-soc-alerts-retention` ile kaydedin. Politika önceliği ve çakışan şablonları kontrol edin.
2. Bir test indeksiyle geçişleri ve silinecek indekslerin kapsamını ISM Explain üzerinden teyit edin. Test kopyasında kısa süre hedefleyip snapshot’tan geri yükleme deneyin.
3. Kurumun saklama kararı, mevcut snapshot ve geri yükleme testi kayda alındıktan sonra hedef alert indekslerine uygulayın. ISM şablonu yeni indeksleri hedefler. Var olan indeksleri tek tek gözden geçirip açıkça bağlayın.
4. İndeks sağlık durumu, disk watermark ve ISM hata olayları için ayrı operasyon alarmı kullanın. Hot/warm ayrımı gereken kümelerde düğüm özellikleri ve allocation içeren ayrı politika oluşturun.

[Wazuh index lifecycle management](https://documentation.wazuh.com/current/user-manual/wazuh-indexer-cluster/index-lifecycle-management.html)
