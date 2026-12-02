# Ayrıcalıklı erişim incelemesi

1. SOC 03’te ayrıcalıklı grup SID eşleşmesini ve olay türünü doğrulayın. `subjectUserName` aktör, `targetSid` grup, `memberSid` veya `memberName` eklenen/çıkarılan üyedir. 4672 ayrıcalıklı oturum bilgisi sağlar.
2. Aktör için aynı host ve yakın zaman penceresinde 4672 `subjectLogonId` ile 4624 `targetLogonId` değerini eşleştirin. IP yoksa oturumu bilinmeyen kaynak olarak işaretleyin. Üyelik değişikliği için aynı olayın aktör oturum bilgisini kullanın.
3. Hedef, değişiklik bileti, işlem hesabı ve saat için AD sahibiyle çapraz kontrol yapın. Geçerli onay yoksa SOC lead ile öncelik belirleyin. SOC 06 süreç zaman çizelgesi ve SOC 04 servis/görev kayıtlarını kontrol edin.
4. Teyit edilen üyeliği kimlik sahibiyle geri alın. Etkilenen erişim yollarını test edin. Geri dönüş koşulunu, kanıtı ve ilgili sahibi vakaya ekleyin.
5. İstisnaları ve ayrıcalıklı SID envanterini gözden geçirin. Kurum profiline yeni SID eklendiğinde dashboard paketini yeniden üretin.

[Olay müdahalesi](Incident-Response-Runbook.md) · [SOC 03](../dashboards/SOC-Dashboard-3-Privilege-Escalation.md)
