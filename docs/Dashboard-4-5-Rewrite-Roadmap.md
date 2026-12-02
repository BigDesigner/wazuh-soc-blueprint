# Dashboard 4 ve 5 geçişi

Önceki Markdown tasarımının karşılığı [SOC 04](../dashboards/SOC-Dashboard-4-Persistence.md) ve [SOC 05](../dashboards/SOC-Dashboard-5-Threat-Intel-IOC.md) olarak üretiliyor. Geçişte ağ oturumu ile SMB paylaşım erişimi ayrıldı. Sysmon DNS ve Registry akışı gerçek Windows alanlarıyla tanımlandı. Tehdit istihbaratı ve zararlı yazılım kanıtı için ayrı işlevler, dışa giden trafik için açık yön alanı tanımlandı.

Kurulum sırası Windows denetim ilkeleri ve Sysmon → Wazuh kuralları → index alanları ve pipeline → siteye özel NDJSON → staging olay kanıtı. Güncel açık işler ve yayın kabulü [proje analizinde](Project-Analysis.md).
