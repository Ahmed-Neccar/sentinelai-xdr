# Analist ekranı ve ilk kullanım denemesi

## Sistem sağlığını yorumlama (C3-20)

Özet sayfasında **Hizmet ve veri alımı** kartındaki son güncelleme zamanını kontrol edin. Veri alım gecikmesi son olay zamanı ile alım zamanı arasındaki farktır. Gösterilen değer uçtan uca yanıt süresi değildir. Negatif değer saat farkı olarak gösterilir. Eksik ölçüm çizgiyle, ölçülen sıfır ise sayı ile gösterilir.

Bekleyen iş sayısı ile en uzun bekleme süresini birlikte izleyin. İş sayısı artarken en eski işin yaşı da büyüyorsa işleyici durumunu inceleyin. Redis uyarısı ile API ve veritabanı erişimini ayrı değerlendirin. Yenileme başarısızsa önce son güncelleme zamanına bakın.

**Sistem sağlığı** kartında bildirim satırındaki bekleyen teslimler ve son 24 saatteki başarısız teslimler ayrı sayılır. Bir veya daha fazla başarısız teslim özet sayacına tek sorun olarak eklenir. Bekleyen teslimler tek başına başarısızlık sayılmaz. Yeni ölçüm alınamıyorsa önceki sayılar güncel kabul edilmemelidir.

## Ekran matrisi (C3-14)

Her oturumda sürüm SHA, dil, rol, tarayıcı, işletim sistemi ve yardımcı teknoloji sürümünü kaydedin. Türkçe ve İngilizce sonuçları ayrı satırlarda tutun. Denenmemiş hücreleri beklemede bırakın.

| Ekran | Klavye | Ekran okuyucu | %200 yakınlaştırma | Mobil |
|---|---|---|---|---|
| Giriş | Tab sırası ve Enter | Hata ile alan ilişkisi | Giriş düğmesi | Sanal klavye |
| Özet | Kart taşıma ve geri alma | Sıra ve sağlık bildirimi | Kart taşması | Düğmeyle taşıma |
| Olaylar | Filtre ve kaydetme | Sonuç sayısı | Filtre adları | Kolon seçimi |
| Bulgular | Başlık ve kanıt sekmesi | Başlık seviyeleri | Kanıt ayrıntısı | Panel kapatma |
| Vakalar | Ata, not ekle, çöz | Kayıt ve hata mesajı | İşlem alanları | Not yazma |
| Ayarlar | Escape ile geri dön | İletişim kutusu adı | Odak görünürlüğü | Kapatma hedefi |

Her hücre için adımı, beklenen sonucu, gerçekleşeni ve kanıt bağlantısını yazın. Klavye odağı görünür olmalı, gizli denetimlere gitmemeli ve iletişim kutusu kapanınca çağıran denetime dönmelidir. Dar ekran benzetimi fiziksel cihaz denemesi yerine geçmez.

## İlk kullanıcı denemesi (C3-27)

Yetkili operatör onayıyla, ilk kez kullanan yönetici ve analistlerle ayrı oturum açın. Yalnızca izole örnek kuruluş ve sahte kayıtlar kullanın. Katılımcı onayı olmadan kayıt almayın. Kimlik ve kişisel veri toplamadan rol ve anonim oturum kodu kullanın.

1. Yönetici bir teslim hatasını ve en eski bekleyen işin süresini bulsun. Bekleyen ve başarısız teslimleri ayırt etsin.
2. Yönetici örnek veri kaynağının durumunu bulsun. Bağlantı başlatmadan eksik gereksinimi açıklasın.
3. Analist örnek bulguyu filtrelesin, kanıtı açsın ve filtreyi kaybetmeden listeye dönsün.
4. Analist deneme vakasını kendine atasın, not eklesin ve çözülmüş duruma getirsin. Yeniden açarak kaydı doğrulasın.

Süreyi görevi okuduktan sonra başlatın ve doğrulanan sonuçta veya katılımcı bıraktığında durdurun. Yardım verilen görevleri bağımsız başarılardan ayrı sayın. Erişilebilirlik engeli veya katılımcı isteğinde denemeyi durdurun. Gerçek müdahale, bildirim veya dış bağlantı başlatmayın.

| Oturum | SHA | Rol | Dil | Görev | Süre (sn) | Bağımsız / yardımlı / tamamlanmadı | Engel | Kanıt |
|---|---|---|---|---|---:|---|---|---|
| Beklemede | — | — | — | — | — | — | — | — |

Bağımsız başarı oranını bağımsız tamamlanan görevler / başlatılan görevler olarak raporlayın. Tamamlanma süresini rol ve görev bazında örnek sayısı ve medyanla verin. Hiç başlatılmayan görevlerde sonuç üretmeyin. Gerçek katılımcı kanıtı ve yetkili kararı gelmeden kabul vermeyin.
