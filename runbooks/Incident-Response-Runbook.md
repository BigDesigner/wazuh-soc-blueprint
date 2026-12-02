# SOC olay müdahalesi

## İlk 10 dakika

1. SOC 00 kritik kuyruğunda kural ID’si, uyarı `id`, agent ve olay zamanını kaydedin. SOC 08’de kaynağın sinyal verdiğini kontrol edin.
2. Vaka açın ve sahip atayın. Kural seviyesi, etkilenen varlığın iş kritikliği, olayın devam edip etmediği ve kanıt gücüyle vaka önceliğini belirleyin.
3. Kimlik için SOC 01–03, kalıcılık SOC 04, IOC SOC 05, süreç SOC 06 ve zafiyet SOC 07 ekranlarından olay zaman çizelgesi oluşturun. Ham satır için Discover’da aynı `id` ve zaman penceresini kullanın.
4. Agent kimliğini ve durumunu Wazuh Agents ekranında veya `/var/ossec/bin/agent_control -i AGENT_ID` ile doğrulayın. `agent_control -L` kullanılabilir Active Response komutlarını listeler.
5. Kanıtı SHA-256, edinme zamanı ve erişim kayıtlarıyla onaylı konuma kaydedin. Discover olayları CSV/JSON olarak, Saved Objects ise yapılandırma yedeği için NDJSON olarak ayrılır.

## Karar, sahip ve hedef süre

| Vaka | İlk sahip | Hedef ilk yanıt |
|---|---|---|
| Kritik ve sürmekte olan hesap, zararlı süreç veya dış erişim | SOC lead ve IR on-call | 10 dk |
| Yüksek şüphe ve ek kanıt gereken sinyal | Tier 2 | 15 dk |
| Başarısız giriş, baseline veya kaynak anormalliği | Tier 1 | 30 dk |
| Telemetri kesintisi | SIEM platform sahibi | Varlık kritikliğine göre aynı SLA |

Kurum vaka yönetiminde on-call iletişim yolu ve yedek sorumlu bulunur. SLA başlangıcı, teyit, müdahale ve toparlanma zamanları aynı vakaya yazılır.

## Müdahale ve geri dönüş

- Doğrulanmış kötü amaçlı kaynak IP için ağ ekibiyle kapsamı ve istisnaları belirleyin. Wazuh’un IP engellemesi yalnızca o adresi engeller. Cihaz izolasyonu için kurumun yetkili EDR/ağ izolasyon yolunu kullanın. Yönetim ve can güvenliği etkilerinde ilgili varlık sahibiyle koordine edin.
- Hesap etkisinde IdP/AD sahibi ile parolayı ve erişimi sıfırlayın. Mevcut oturum, refresh token ve biletler için kullanılan kimlik altyapısına özgü iptali doğrulayın.
- Müdahale öncesi kanıtı, onay veren rolü, uygulanacak kapsamı ve geri alma koşulunu vakaya ekleyin. Aksiyon sonrası bağlantı/iş servisi testini kaydedin.
- Güvenli toparlanma sonrası vaka zaman çizelgesini tamamlayın. Tekrarlanan uyarılar için deduplikasyon ve eşik değişikliklerini örnek olaylarla test edin.

[Wazuh agent_control](https://documentation.wazuh.com/current/user-manual/reference/tools/agent-control.html) · [Brute force](Brute-Force-Runbook.md) · [Ayrıcalık](Privilege-Escalation-Runbook.md)
