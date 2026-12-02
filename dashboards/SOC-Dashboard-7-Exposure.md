# SOC 07 | Zafiyet, Yapılandırma ve Uyumluluk

Zafiyet envanteri, CVE–ajan–paket bulgularını gösterir ve global olay zaman penceresini kullanmaz. SCA ve kontrol etkinliği ise uyarı penceresine bağlıdır. Wazuh Vulnerability Detection ve SCA veri akışlarını etkinleştirin.

Bu dosya `scripts/catalog.py` üzerinden üretilir. Varsayılan olay penceresi 24 saattir.

## Panel 1 — Kritik zafiyet bulguları

- Görünüm `Sayaç`
- Kaynak `wazuh-states-vulnerabilities-*`

```lucene
vulnerability.severity:Critical
```

## Panel 2 — Kritik bulgulu varlıklar

- Görünüm `Sayaç`
- Kaynak `wazuh-states-vulnerabilities-*`
- Benzersiz değer alanı `agent.id`

```lucene
vulnerability.severity:Critical
```

## Panel 3 — Zafiyet bulguları · önem dağılımı

- Görünüm `Toplam tablosu`
- Kaynak `wazuh-states-vulnerabilities-*`
- Alanlar `vulnerability.severity`

## Panel 4 — Kritik / yüksek CVE ve etkilenen varlık

- Görünüm `Toplam tablosu`
- Kaynak `wazuh-states-vulnerabilities-*`
- Alanlar `vulnerability.id`, `agent.name`

```lucene
vulnerability.severity:(Critical OR High)
```

## Panel 5 — Zafiyet envanteri · paket ve CVE

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-states-vulnerabilities-*`
- Alanlar `agent.name`, `vulnerability.id`, `vulnerability.severity`, `vulnerability.score.base`, `package.name`, `package.version`

```lucene
vulnerability.severity:(Critical OR High)
```

## Panel 6 — SCA yapılandırma kontrolü uyarıları

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.sca.policy`, `data.sca.check.title`, `data.sca.check.result`, `rule.description`

```lucene
rule.groups:(sca)
```

## Panel 7 — PCI DSS etiketli uyarılar

- Görünüm `Toplam tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `rule.pci_dss`
- Uyarı etiketleri denetim kanıtı setine bağlanır. Kontrol başarısı otomatik olarak hesaplanmaz.

```lucene
_exists_:rule.pci_dss
```
