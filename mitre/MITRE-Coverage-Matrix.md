# MITRE ATT&CK eşleme matrisi

Durumlar bir panelin kapsadığı kanıt türünü gösterir. **Kural** eşleme Wazuh yerel kuralında bulunur. **Sinyal** inceleme sağlar ve davranışın ayrıca teyit edilmesi gerekir. Kurum veri akışında kabul testi yapıldığında örnek olay/vaka kaydı eklenir.

| ATT&CK | Sinyal ve panel | Durum |
|---|---|---|
| T1110 | SOC 01 giriş hataları, kural 100300 aynı kaynak | Kural |
| T1110.003 | SOC 01 aynı kaynak, çok sayıda farklı hedef hesap | Sinyal, ayrı spray eşiği kurulmadı |
| T1078 | SOC 01 başarısız ve başarılı giriş, SOC 03 oturum | Sinyal |
| T1021.001 | SOC 02 RemoteInteractive olayları | Sinyal |
| T1021.002 | SOC 04 5140/5145 ve hedef paylaşım | Sinyal |
| T1098 | SOC 03 grup üyeliği ve hesap değişikliği | Sinyal |
| T1136.001 / T1136.002 | SOC 03 4720, yerel/etki alanı olay bağlamı | Sinyal |
| T1053.005 | SOC 04 4698, kural 100200 | Kural |
| T1543.003 | SOC 04 4697/7045, kural 100201/100202 | Kural |
| T1547.001 | SOC 04 Sysmon 12–14, kural 100203 | Kural |
| T1550.002 | SOC 04 NTLM ağ oturumu | Sinyal, ek uç nokta ve oturum doğrulaması |
| T1059.001 | SOC 06 PowerShell 4104 | Sinyal, içerik ve süreç bağlamı |
| T1003.001 | SOC 06 Sysmon 10, kural 100404 | Kural, erişim maskesi ve kaynak doğrulanır |
| T1055 | SOC 06 Sysmon 8 ve 25, kural 100405/100406 | Kural, alt teknik süreç bağlamına bağlı |
| T1070.001 (Wazuh 4.14) / T1685.005 (güncel ATT&CK) | SOC 06, Windows 1102/104, kural 100500/100501 | Kural |
| T1071.004 | SOC 05 Sysmon 22 DNS, TLD izleme listesi | Sinyal, DNS/C2 teyidi gerekir |
| T1486 | SOC 04 FIM hacmi ve kural 100601 | Kural, yüksek hacim ek dosya ve uç nokta kanıtıyla teyit edilir |
| T1490 | SOC 04 kurtarma engelleme, kural 100600 | Kural, süreç bağlamı ve değişiklik onayı doğrulanır |
| T1219 | SOC 06 süreç ve SOC 05 ağ bağlamı | Ortama özel onaylı yazılım envanteriyle ek korelasyon gerekir |

[T1136 Create Account](https://attack.mitre.org/techniques/T1136/) · [T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/) · [Windows Event Log Clearing](https://attack.mitre.org/techniques/T1685/005/) · [MITRE Enterprise](https://attack.mitre.org/matrices/enterprise/)
