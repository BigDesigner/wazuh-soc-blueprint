# Wazuh SOC Blueprint katkı rehberi

1. Panel eklemek için [kataloğu](scripts/catalog.py) düzenleyin. Sabit nesne kimliklerini koruyun ve [panel standardını](docs/AI-Agent-Panel-Standard.md) izleyin.
2. [Tekrar kurallarını](docs/AI-Agent-Overlap-Rules.md), [ATT&CK matrisini](mitre/MITRE-Coverage-Matrix.md) ve ilgili runbook bağlantılarını kontrol edin.
3. `python scripts/build_dashboards.py --with-docs` ve `python -m unittest discover -s tests -v` çalıştırın. Sorgu veya mapping değişikliklerine uygun pozitif ve negatif örnek ekleyin.
4. Hata kaydına hedef sürümü, kaynak indeksini, sansürlenmiş olay alanlarını, beklenen sonucu ve gerçekleşen sonucu ekleyin.
