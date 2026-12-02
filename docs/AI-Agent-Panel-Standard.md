# SOC panel standardı

Dashboard tanımları [katalogdan](../scripts/catalog.py) üretilir. [Derleyici](../scripts/build_dashboards.py) OpenSearch Saved Objects paketini ve panel referanslarını aynı veriden oluşturur. Üretilen dosyaları güncellemek için `python scripts/build_dashboards.py --with-docs` çalıştırın.

- Panel anahtarı sabittir. Başlık, ölçtüğü olayı ve varsa pencereyi veya birimi açıklar.
- Sorgu OpenSearch **Lucene** kullanır. Olay numarasını kaynak sağlayıcı veya kanal ile sınırlandırın. Tam değer ve toplama için alan tipini doğrulayın.
- Kritik/eylem gerektiren sinyal önce, trend ve dağılım ardından, olay kanıtı en yakın inceleme adımında gelir.
- Kanıt için sıralı Discover tablosu, sayı için Metric, zaman için Histogram, dağılım için terim tablosu kullanılır. Olay satırlarını toplama tablosundan ayırın.
- Eşik, üst-N, yaklaşık benzersiz sayım, çok değerli etiket, boş veri ve opsiyonel kaynak gibi sınırlamaları analist notunda belirtin.
- Olay kodu ve ATT&CK etiketi için gerçek veri senaryosu kaydı ve varsa Wazuh kuralı verin. İzleme davranışı ile teyit edilmiş olay arasında ayrım yapın.
- Ham komut, kullanıcı ve ağ ayrıntıları için hedef tenant’ta okuma yetkisi test edilir. Dışa aktarımda panel bağlantıları ve yerleşim `--check` ve testlerle doğrulanır.

[Panel tekrarları](AI-Agent-Overlap-Rules.md) · [Kabul kapıları](Project-Analysis.md#sürüm-kabul-kapıları)
