"""Dashboard definitions for the Wazuh 4.14 alert and inventory schemas."""

from ipaddress import ip_network


WIN = "data.win.eventdata."
HOST = "agent.name"
USER = WIN + "targetUserName"
IP = WIN + "ipAddress"
LEVEL = "rule.level"
RULE = "rule.description"
TIME = "timestamp"
SECURITY = 'data.win.system.channel:Security'
SYSMON = 'data.win.system.providerName:"Microsoft-Windows-Sysmon"'
POWERSHELL = 'data.win.system.providerName:("Microsoft-Windows-PowerShell" OR "PowerShellCore")'
FIM = 'rule.groups:syscheck'
PRIVATE = "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"
SPECIAL = (
    PRIVATE + " 0.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16"
    " 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 198.18.0.0/15 198.51.100.0/24"
    " 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 ::/128 ::1/128"
    " 64:ff9b:1::/48 100::/64 2001:db8::/32 3fff::/20 fc00::/7 fe80::/10 ff00::/8"
)


def events(*ids):
    return f'data.win.system.eventID:({" OR ".join(map(str, ids))})'


def networks(field, ranges):
    terms = ' OR '.join(f'"{ip_network(net)}"' for net in ranges)
    return f'{field}:({terms})'


def group(*names):
    return f'rule.groups:({" OR ".join(names)})'


def human(field=USER):
    return f'{field}:* AND NOT {field}:(*$ OR "-" OR "ANONYMOUS LOGON")'


def source_ip():
    return f'{IP}:* AND NOT {IP}:("-" OR "::1" OR 127.* OR "0.0.0.0")'


def panel(key, title, query='', *, kind='table', fields=(), source='alerts', interval='1h',
          label='Olay', note='', distinct=None, sort=()):
    return dict(key=key, title=title, query=query, kind=kind, fields=fields, source=source,
                interval=interval, label=label, note=note, distinct=distinct, sort=sort)


def dashboard(number, slug, title, legacy, intro, *panels):
    return dict(number=number, slug=slug, title=title, legacy=legacy, intro=intro, panels=panels)


def build_catalog(site):
    failed = f'({SECURITY} AND {events(4625)}) OR (NOT data.win.system.eventID:* AND {group("authentication_failed")})'
    success = f'{SECURITY} AND {events(4624)}'
    rdp = f'{SECURITY} AND {events(4624, 4625)} AND {WIN}logonType:10 AND {human()}'
    rdp_ok = f'{success} AND {WIN}logonType:10 AND {human()}'
    rdp_fail = f'{SECURITY} AND {events(4625)} AND {WIN}logonType:10 AND {human()}'
    local = networks('soc.source_ip', site['internal_networks'])
    vpn = (networks('soc.source_ip', site['vpn_networks']) if site['vpn_networks']
           else 'soc.source_zone:vpn')
    public = f'soc.source_ip:* AND NOT {networks("soc.source_ip", SPECIAL.split())} AND NOT {local} AND NOT {vpn}'
    destination = f'soc.destination_ip:* AND NOT {networks("soc.destination_ip", SPECIAL.split())} AND NOT {networks("soc.destination_ip", site["internal_networks"])}'
    group_ids = ' OR '.join(f'"{sid}"' for sid in site['privileged_group_sids'])
    admin = f'{SECURITY} AND {events(4728, 4732, 4756)} AND {WIN}targetSid:({group_ids})'
    network_logons = f'{success} AND {WIN}logonType:3 AND {human()}'
    ioc = '(rule.id:87105 OR rule.groups:threat_intel_positive)'
    malware = f'rule.id:87105 OR {group("malware", "virustotal_malicious", "windows_defender_malware")}'
    service = f'({SECURITY} AND {events(4697)}) OR (data.win.system.channel:System AND {events(7045)})'
    process = f'(({SECURITY} AND {events(4688)}) OR ({SYSMON} AND {events(1)}))'
    office_or_shell = '(*winword.exe OR *excel.exe OR *powershell.exe OR *cmd.exe)'
    system_tool = '(*whoami.exe OR *net.exe OR *nltest.exe OR *vssadmin.exe)'
    selected_processes = (
        f'({SECURITY} AND {events(4688)} AND {WIN}parentProcessName:{office_or_shell} AND {WIN}newProcessName:{system_tool}) '
        f'OR ({SYSMON} AND {events(1)} AND {WIN}parentImage:{office_or_shell} AND {WIN}image:{system_tool})'
    )
    critical = f'{LEVEL} >= {site["critical_rule_level"]}'
    auth_fields = (HOST, WIN + 'targetDomainName', USER, IP, WIN + 'logonType', 'data.win.system.eventID', LEVEL)
    return (
        dashboard(0, 'overview', 'SOC Genel Bakış', 'SOC-Dashboard-0-Overview.md',
            'Kritik kuyruğu inceleyin, ardından ilgili çalışma ekranına geçin. Varsayılan pencere son 24 saattir. Sayılar Wazuh uyarı belgeleridir. Olay vakaları ve müdahale SLA kayıtları kurumun vaka yönetiminde tutulur.',
            panel('critical', 'Kritik uyarılar', critical, kind='metric'),
            panel('high', 'Yüksek uyarılar', f'{LEVEL} >= 10 AND {LEVEL} < {site["critical_rule_level"]}', kind='metric'),
            panel('hosts', 'Uyarı üreten varlıklar', 'agent.id:* AND NOT agent.id:000', kind='metric', distinct='agent.id', label='Varlık'),
            panel('volume', 'Toplam uyarı', kind='metric'),
            panel('queue', 'Kritik uyarı kuyruğu', critical, kind='search', fields=(LEVEL, HOST, RULE, 'rule.id', 'rule.mitre.id', 'id'), sort=(LEVEL, TIME)),
            panel('trend', 'Uyarı hacmi ve seviye', kind='line', fields=(LEVEL,)),
            panel('top', 'En çok kritik uyarı alan varlıklar', critical, fields=(HOST, RULE)),
            panel('sources', 'Kaynak bazında ilk ve son uyarılar', kind='last', fields=('decoder.name',), note='Sessiz kaynak için Telemetri ekranında beklenen agent ve kanal envanterini karşılaştırın.')),
        dashboard(1, 'authentication', 'Kimlik Doğrulama ve Korelasyon', 'SOC-Dashboard-1.md',
            'Önce eşik uyarılarına ve trende bakın. Uzun zaman aralığında grafik kovaları büyüyebilir. Sonuç ve zaman sırasını ham olay satırlarında, kullanıcı etki alanı ve hedef host ile teyit edin.',
            panel('failures', 'Başarısız giriş', failed, kind='metric'),
            panel('brute', 'Aynı kaynaktan giriş hatası eşiği', 'rule.id:100300', kind='metric', note='Yerel Wazuh kuralı 50 olay / 300 s. Analist eşiği ve motor eşiği ayrı etiketlenir.'),
            panel('trend', 'Başarısız giriş trendi · 5 dk hedef', failed, kind='line', interval='5m'),
            panel('sources', 'Windows başarısız giriş kaynakları', f'{SECURITY} AND {events(4625)} AND {source_ip()} AND {human()}', fields=(IP,)),
            panel('targets', 'Hedeflenen Windows hesapları', f'{SECURITY} AND {events(4625)} AND {human()}', fields=(WIN + 'targetDomainName', USER)),
            panel('ip-trend', 'Kaynak IP zaman çizelgesi · ilk 10', f'{SECURITY} AND {events(4625)} AND {source_ip()} AND {human()}', kind='line', fields=(IP,), interval='5m', note='İlk 10 seçimi her zaman kovası içindir. Uzun zaman aralığında kova boyutunu grafik ekseninden doğrulayın.'),
            panel('sequence', 'Başarı ve hata olayları · zaman sıralı', f'{SECURITY} AND {events(4624, 4625)} AND {human()}', kind='search', fields=auth_fields, note='Aynı hesap/etki alanı + kaynak IP + hedef host üzerinde hata sonrası başarıyı zaman sırasıyla doğrulayın.')),
        dashboard(2, 'rdp', 'RDP ve Uzak Erişim', 'SOC-Dashboard-2-RDP-Deep.md',
            'İnternet kaynağı → trend → VPN/iç ağ → ham olaylar. RDP başarısızlık panelleri LogonType 10 kullanır. Bazı ön oturum/NLA olayları için TerminalServices kayıtları ve VPN oturumları ek bağlam sağlar. VPN ağları site profilinde tanımlanır.',
            panel('public', 'İnternet kaynaklı başarılı RDP', f'{rdp_ok} AND {public}', kind='metric', note='IP zenginleştirme gerekir. Sıfır sonucunda Telemetri ekranındaki zenginleştirme sayacını doğrulayın.'),
            panel('trend', 'RDP başarı ve hata trendi', rdp, kind='line', fields=('data.win.system.eventID',)),
            panel('users', 'Başarılı RDP kullanıcıları', rdp_ok, fields=(WIN + 'targetDomainName', USER)),
            panel('fail-ips', 'Başarısız RDP kaynakları', f'{rdp_fail} AND {source_ip()}', fields=(IP,)),
            panel('public-rows', 'İnternet RDP olayları · kanıt', f'{rdp_ok} AND {public}', kind='search', fields=auth_fields),
            panel('internal-trend', 'İç ağ RDP başarı ve hata trendi', f'{rdp} AND {local} AND NOT {vpn}', kind='line', fields=('data.win.system.eventID',)),
            panel('internal', 'İç ağ RDP oturumları', f'{rdp_ok} AND {local} AND NOT {vpn}', fields=(IP, USER, HOST)),
            panel('vpn', 'VPN üzerinden başarılı RDP', f'{rdp_ok} AND {vpn}', fields=(IP, USER, HOST)),
            panel('vpn-spread', 'VPN IP başına RDP hedefi', f'{rdp_ok} AND {vpn}', fields=(IP,), distinct='agent.id', label='Benzersiz hedef', note='VPN IP paylaşımı ve zaman içinde yeniden tahsis için oturum kaydıyla doğrulayın.'),
            panel('rows', 'RDP oturumları · ham olaylar', rdp, kind='search', fields=auth_fields)),
        dashboard(3, 'identity', 'Ayrıcalıklar ve Hesap Değişiklikleri', 'SOC-Dashboard-3-Privilege-Escalation.md',
            'Ayrıcalıklı gruplar SID ile belirlenir. Yerel Administrators varsayılandır. Kurumun etki alanı ve özel rol SID’lerini site profiline ekleyin. Grup, hedef üye ve işlemi yapan hesap ayrı alanlardır.',
            panel('admin-add', 'Ayrıcalıklı gruba üye ekleme', admin, kind='metric'),
            panel('group-rows', 'Grup değişiklikleri · aktör, grup ve üye', f'{SECURITY} AND {events(4728, 4729, 4732, 4733, 4756, 4757)}', kind='search', fields=(HOST, WIN + 'subjectUserName', WIN + 'targetUserName', WIN + 'targetSid', WIN + 'memberSid', WIN + 'memberName', 'data.win.system.eventID')),
            panel('special', 'Özel yetkili oturumlar · 4672', f'{SECURITY} AND {events(4672)} AND {human(WIN + "subjectUserName")}', fields=(HOST, WIN + 'subjectUserName')),
            panel('account', 'Hesap yaşam döngüsü', f'{SECURITY} AND {events(4720, 4722, 4725, 4726, 4738, 4740)}', kind='search', fields=(HOST, WIN + 'subjectUserName', USER, WIN + 'targetDomainName', 'data.win.system.eventID')),
            panel('session', 'Ayrıcalıklı oturum ve kaynak IP · korelasyon kayıtları', f'{SECURITY} AND {events(4624, 4672)}', kind='search', fields=(HOST, USER, WIN + 'targetLogonId', WIN + 'subjectUserName', WIN + 'subjectLogonId', IP, 'data.win.system.eventID'), note='Aynı host ve zaman penceresinde 4672 SubjectLogonId ↔ 4624 TargetLogonId. Eşleşme bulunamazsa IP bilinmiyor.')),
        dashboard(4, 'persistence', 'Kalıcılık, Yanal Hareket ve Dosya Bütünlüğü', 'SOC-Dashboard-4-Persistence.md',
            'LogonType 3 genel ağ oturumudur. SMB/paylaşım erişimi için 5140/5145, NTLM için hedef ve ek bağlam kullanın. 4697 ve 7045 aynı servis kurulumuna ait iki ayrı kayıt olabilir.',
            panel('shares', 'SMB paylaşım erişimleri', f'{SECURITY} AND {events(5140, 5145)}', kind='search', fields=(HOST, IP, WIN + 'subjectUserName', WIN + 'shareName', WIN + 'relativeTargetName')),
            panel('network', 'Ağ oturumu trendi · LogonType 3', network_logons, kind='line', interval='5m'),
            panel('ntlm', 'NTLM ağ oturumları', f'{network_logons} AND {WIN}authenticationPackageName:NTLM', fields=(HOST, USER, IP), note='NTLM sinyali relay veya Pass-the-Hash için tek başına yetersizdir.'),
            panel('tasks', 'Zamanlanmış görev değişiklikleri', f'{SECURITY} AND {events(4698, 4699, 4702)}', kind='search', fields=(HOST, WIN + 'taskName', WIN + 'subjectUserName', 'data.win.system.eventID')),
            panel('services', 'Servis kurulumu · 4697 / 7045', service, kind='search', fields=(HOST, WIN + 'serviceName', WIN + 'imagePath', WIN + 'serviceFileName', WIN + 'accountName', 'data.win.system.eventID')),
            panel('autorun', 'Run / RunOnce kayıt defteri değişiklikleri', 'rule.id:100203', kind='search', fields=(HOST, WIN + 'targetObject', WIN + 'image')),
            panel('fim', 'Dosya bütünlüğü değişiklikleri', FIM, kind='search', fields=(HOST, 'syscheck.event', 'syscheck.path', RULE)),
            panel('fim-trend', 'Dosya bütünlüğü hacmi · 5 dk hedef', FIM, kind='line', interval='5m'),
            panel('impact', 'Kurtarma engelleme ve yoğun FIM uyarıları', 'rule.id:(100600 OR 100601)', kind='search', fields=(HOST, LEVEL, 'rule.id', RULE, 'syscheck.path'), note='Kurtarma engelleme ve yoğun dosya değişikliği ayrı sinyallerdir. Olay bağlamını SOC 06 ve FIM satırlarıyla teyit edin.')),
        dashboard(5, 'threat-intelligence', 'Tehdit İstihbaratı, Ağ ve DNS', 'SOC-Dashboard-5-Threat-Intel-IOC.md',
            'Pozitif IOC sonucunu kaynağı ve zamanı ile inceleyin. DNS TLD ve dış trafik panelleri araştırma sinyalidir. Dış trafik yönü bir firewall decoder/entegrasyonundan gelmelidir.',
            panel('ioc', 'Pozitif IOC eşleşmeleri', ioc, kind='search', fields=(HOST, 'data.integration', 'data.ioc.value', 'data.virustotal.source.file', 'data.virustotal.permalink', RULE)),
            panel('malware', 'Zararlı yazılım kanıtları', malware, kind='search', fields=(HOST, 'rule.id', 'data.virustotal.malicious', 'data.virustotal.source.sha1', 'data.virustotal.source.file', 'syscheck.sha256_after', RULE)),
            panel('network', 'Dışa giden bağlantıların hedefleri', f'{group("firewall")} AND data.direction:(outbound OR egress) AND {destination}', fields=('soc.destination_ip',), note='Yalnızca yönü decoder tarafından belirtilen uyarılar. Trafik hacmi ve beaconing ayrı ölçülür.'),
            panel('dns', 'DNS izleme listesi', f'{SYSMON} AND {events(22)} AND soc.dns_name:(*.xyz OR *.top OR *.click OR *.gq)', kind='search', fields=(HOST, 'soc.dns_name', WIN + 'image', WIN + 'queryStatus')),
            panel('mitre', 'ATT&CK etiketli uyarılar · ilk teknikler', 'rule.mitre.id:*', fields=('rule.mitre.id',), note='Çok etiketli belge birden çok kovaya girebilir. Hacim, teknik kapsama oranını veya saldırı evresini ölçmez.')),
        dashboard(6, 'execution', 'Süreç, PowerShell ve Uç Nokta Olayları', 'SOC-Dashboard-6-Execution-Process.md',
            'Security 4688 ile Sysmon olayları kaynak şemaları ayrılarak okunur. Komut satırı ve script içeriği hassastır. Ham olay erişimini SOC yetkileriyle sınırlandırın.',
            panel('powershell-watch', 'PowerShell içerik izleme listesi', f'{POWERSHELL} AND {events(4104)} AND {WIN}scriptBlockText:(*invoke-* OR *iex* OR *base64* OR *bypass*)', kind='search', fields=(HOST, WIN + 'scriptBlockId', WIN + 'scriptBlockText'), note='Anahtar sözcükler araştırma sinyali sağlar. İçerik alanı indekslenmeyen uzun kayıtlar için aşağıdaki ham olay panelini kullanın.'),
            panel('powershell', 'PowerShell script blokları · 4104', f'{POWERSHELL} AND {events(4104)} AND {WIN}scriptBlockText:*', kind='search', fields=(HOST, WIN + 'scriptBlockId', WIN + 'messageNumber', WIN + 'scriptBlockText'), note='Uzun içerik terim kovasına konmaz. Parçalı script için ScriptBlockId ve MessageNumber kullanın.'),
            panel('process-watch', 'Office veya kabuktan başlatılan seçili araçlar', selected_processes, kind='search', fields=(HOST, WIN + 'parentProcessName', WIN + 'newProcessName', WIN + 'parentImage', WIN + 'image'), note='Meşru yönetim işlemlerini değişiklik kaydı ve süreç ağacıyla ayırın.'),
            panel('process', 'Süreç oluşturma · Security ve Sysmon', process, kind='search', fields=(HOST, 'soc.parent_process', 'soc.process', WIN + 'parentProcessName', WIN + 'newProcessName', WIN + 'parentImage', WIN + 'image', WIN + 'commandLine')),
            panel('lsass', 'LSASS erişimi · Sysmon 10', f'{SYSMON} AND {events(10)} AND (rule.id:100404 OR soc.target_process:*lsass.exe)', kind='search', fields=(HOST, WIN + 'sourceImage', WIN + 'targetImage', WIN + 'grantedAccess', WIN + 'callTrace')),
            panel('thread', 'Uzak thread oluşturma · Sysmon 8', f'{SYSMON} AND {events(8)}', kind='search', fields=(HOST, WIN + 'sourceImage', WIN + 'targetImage', WIN + 'startModule')),
            panel('tamper', 'Süreç kurcalama · Sysmon 25', f'{SYSMON} AND {events(25)}', kind='search', fields=(HOST, WIN + 'image', WIN + 'processGuid', WIN + 'type')),
            panel('long', 'Uzun komut satırı · en az 500 karakter', f'{process} AND soc.command_length >= 500', kind='search', fields=(HOST, 'soc.process', 'soc.command_length', WIN + 'commandLine'), note='Sayısal ingest alanı gerekir. Eşik bir araştırma sinyalidir.'),
            panel('log-cleared', 'Windows olay günlüğü temizleme', f'rule.id:(100500 OR 100501) OR ({SECURITY} AND {events(1102)}) OR (data.win.system.channel:System AND {events(104)})', kind='search', fields=(HOST, WIN + 'subjectUserName', 'data.win.system.channel', RULE))),
        dashboard(7, 'exposure', 'Zafiyet, Yapılandırma ve Uyumluluk', 'SOC-Dashboard-7-Exposure.md',
            'Zafiyet envanteri, CVE–ajan–paket bulgularını gösterir ve global olay zaman penceresini kullanmaz. SCA ve kontrol etkinliği ise uyarı penceresine bağlıdır. Wazuh Vulnerability Detection ve SCA veri akışlarını etkinleştirin.',
            panel('critical', 'Kritik zafiyet bulguları', 'vulnerability.severity:Critical', source='vulnerabilities', kind='metric', label='Bulgu'),
            panel('assets', 'Kritik bulgulu varlıklar', 'vulnerability.severity:Critical', source='vulnerabilities', kind='metric', distinct='agent.id', label='Varlık'),
            panel('severity', 'Zafiyet bulguları · önem dağılımı', source='vulnerabilities', fields=('vulnerability.severity',), label='Bulgu'),
            panel('cves', 'Kritik / yüksek CVE ve etkilenen varlık', 'vulnerability.severity:(Critical OR High)', source='vulnerabilities', fields=('vulnerability.id', HOST), label='Bulgu'),
            panel('vuln-rows', 'Zafiyet envanteri · paket ve CVE', 'vulnerability.severity:(Critical OR High)', source='vulnerabilities', kind='search', fields=(HOST, 'vulnerability.id', 'vulnerability.severity', 'vulnerability.score.base', 'package.name', 'package.version')),
            panel('sca', 'SCA yapılandırma kontrolü uyarıları', group('sca'), kind='search', fields=(HOST, 'data.sca.policy', 'data.sca.check.title', 'data.sca.check.result', RULE)),
            panel('controls', 'PCI DSS etiketli uyarılar', 'rule.pci_dss:*', fields=('rule.pci_dss',), note='Uyarı etiketleri denetim kanıtı setine bağlanır. Kontrol başarısı otomatik olarak hesaplanmaz.')),
        dashboard(8, 'telemetry', 'Telemetri Sağlığı ve Kaynaklar', 'SOC-Dashboard-8-Telemetry.md',
            'Son sinyalleri kaynak envanteriyle karşılaştırın. Ajan izleme kayıtları durum örnekleridir. Güncel bağlantı durumu ve yönetici/indexer sağlık kontrolleri Wazuh yerleşik ekranlarından teyit edilir. Entegrasyon kurulu değilse sonuç “bilinmiyor” kabul edilir.',
            panel('agent-samples', 'Ajan bağlantı durumu örnekleri', source='monitoring', kind='search', fields=('id', 'name', 'status', 'version', 'group')),
            panel('channels', 'Windows kanalları · ilk ve son sinyal', 'data.win.system.channel:*', kind='last', fields=('data.win.system.channel',)),
            panel('freshness', 'Ajan bazında uyarı tazeliği', 'agent.id:* AND NOT agent.id:000', kind='last', fields=('agent.id', HOST)),
            panel('coverage', 'IP zenginleştirmesi uygulanan kayıtlar', 'soc.source_ip:*', kind='metric'),
            panel('command', 'Komut uzunluğu hesaplanan kayıtlar', 'soc.command_length:*', kind='metric'),
            panel('linux', 'Linux / Unix giriş ve sudo uyarıları', group('sshd', 'sudo', 'pam'), kind='search', fields=(HOST, 'data.srcip', 'data.srcuser', 'data.dstuser', RULE)),
            panel('cloud', 'Bulut entegrasyonu uyarıları', group('aws', 'azure', 'gcp', 'office365'), kind='search', fields=(HOST, 'data.integration', 'rule.groups', RULE)),
            panel('network', 'Firewall / DNS kaynakları · tazelik', f'{group("firewall", "dns")} OR ({SYSMON} AND {events(22)})', kind='last', fields=('decoder.name',)),
            panel('errors', 'Wazuh yönetim ve kaynak sağlık olayları', group('ossec', 'wazuh', 'agent_disconnected'), kind='search', fields=(HOST, 'manager.name', LEVEL, RULE))),
    )
