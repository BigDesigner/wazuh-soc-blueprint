# SOC 00 | SOC Genel Bakış

Kritik kuyruğu inceleyin, ardından ilgili çalışma ekranına geçin. Varsayılan pencere son 24 saattir. Sayılar Wazuh uyarı belgeleridir. Olay vakaları ve müdahale SLA kayıtları kurumun vaka yönetiminde tutulur.

Bu dosya `scripts/catalog.py` üzerinden üretilir. Varsayılan olay penceresi 24 saattir.

## Panel 1 — Kritik uyarılar

- Görünüm `Sayaç`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`

```lucene
rule.level:[12 TO *]
```

## Panel 2 — Yüksek uyarılar

- Görünüm `Sayaç`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`

```lucene
rule.level:[10 TO 11]
```

## Panel 3 — Uyarı üreten varlıklar

- Görünüm `Sayaç`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Benzersiz değer alanı `agent.id`

```lucene
agent.id:* AND NOT agent.id:000
```

## Panel 4 — Toplam uyarı

- Görünüm `Sayaç`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`

## Panel 5 — Kritik uyarı kuyruğu

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `rule.level`, `agent.name`, `rule.description`, `rule.id`, `rule.mitre.id`, `id`

```lucene
rule.level:[12 TO *]
```

## Panel 6 — Uyarı hacmi ve seviye

- Görünüm `Zaman serisi`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `rule.level`
- Zaman aralığı `1h`

## Panel 7 — En çok kritik uyarı alan varlıklar

- Görünüm `Toplam tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `rule.description`

```lucene
rule.level:[12 TO *]
```

## Panel 8 — Kaynak bazında ilk ve son uyarılar

- Görünüm `İlk/son zaman tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `decoder.name`
- Sessiz kaynak için Telemetri ekranında beklenen agent ve kanal envanterini karşılaştırın.
