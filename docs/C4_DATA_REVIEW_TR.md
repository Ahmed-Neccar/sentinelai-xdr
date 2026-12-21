# C4-19 Yerel inceleme

| Akış | Risk | Kontrol ve kalan doğrulama |
|---|---|---|
| Dosya → ingestion job → olay | Gereksiz saklama ve yanlış dosya silme | workers/tasks.py yükleme kökünü sınırlar. Varsayılan dosya süresi iş oluşturulduktan sonra 30 gün, olay süresi alımdan sonra 90 gün. Kuruluş ayarları süreleri değiştirebilir. PostgreSQL silme ve denetim kaydı testi bekliyor. |
| Olay → tespit → vaka ve denetim | Türetilmiş verinin silme sonrası kalması | Olay temizliği tespit görüntülerini, vakaları ve denetim kayıtlarını korur. Bunlar ve yedekler için ayrı imha kararı gerekli. |
| Bağlayıcı → şifreli kayıt → worker | Kimlik bilgisinin açığa çıkması | connectors/secrets.py AES-GCM kullanır. Çalışma zamanı testi, taşıma ve disk şifreleme kanıtı bekliyor. |
| API → kuruluş verisi | Yetki aşımı | core/permissions.py denetçi yazma ve alım servisi okuma yetkisini sınırlar. Uçtan uca kuruluş ayrımı ayrıca doğrulanmalı. |

C4-20 ve C4-21 için scripts/c4_review.py aday SHA, yerel JSON ve pazar kodlarını alır. Yalnız anonim kanıt kimlikleri kullanın. Boş eksik listesi içerik doğruluğunu veya bağımsızlığı kanıtlamaz. Kapsam ve sözleşmeler hukuk ekibine, bulgu envanteri ve tekrar testleri bağımsız değerlendiriciye aittir.
