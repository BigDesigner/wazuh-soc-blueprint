# Brute force ve parola püskürtme

1. SOC 01 eşik, 5 dk trend ve kaynak IP görünümünden başlangıç zamanını çıkarın. Giriş hatası toplaması ile uyarı kuralı 100300 ayrı ölçümlerdir.
2. Aynı kaynakta tek hesap yoğunluğu ile çok hesap dağılımını ayırın. Bilinen NAT, VPN, kimlik proxy’si ve servis hesaplarını kontrol edin.
3. Ham olay tablosunda 4625→4624 zaman sırasını aynı etki alanı, hesap, kaynak IP ve hedef host üzerinden teyit edin. En yakın sonuç ve zaman aralığını vaka kaydına girin. RDP için SOC 02, özel yetkili oturum için SOC 03’e geçin.
4. Onaylı olay müdahalesi kapsamında yalnızca etkilenmiş hesaplar ve doğrulanmış kaynaklarla sınırlı önlem uygulayın. Kimlik ekibiyle MFA/oturum kontrolü yapın. Varlık ve ağ testiyle geri dönüşü doğrulayın.
5. Kontrollü örneklerle eşik altında, eşikte ve dağıtık kaynak senaryolarını sınayın. Eşik değişikliklerinde kural testini ve yanlış pozitif ölçümünü kaydedin.

[Olay müdahalesi](Incident-Response-Runbook.md) · [SOC 01](../dashboards/SOC-Dashboard-1.md) · [Kurallar](../rules/README.md)
