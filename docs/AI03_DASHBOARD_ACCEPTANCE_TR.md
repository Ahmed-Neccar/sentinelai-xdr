# AI-03 · Dashboard V2 kabul kaydı

[Görev listesi](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/188#issuecomment-8100129263) · [PR #248](https://github.com/Ahmed-Neccar/sentinelai-xdr/pull/248) · [AI-01 sözleşme sınırları](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/188#issuecomment-8101047935)

Temel sürüm eb31bb5. #251 f535eb2 doğrulama adayı yalnız #248 d0b5374 sürümünü içerir. Yeni arayüzün kabulü için güncel #248 ile #247 birlikte doğrulanmalı. Buradaki kontroller ticari yayın onayı vermez.

## Birleşik kabul · güncel

#247 26bfb86, #248 e8df74f üzerine yerel 6f34290 düzeltmeleri ve #249 179eff2. Ayrı doğrulama ağacı c7dc4fead2479e5ec5f68069929748e4d8ec066a. Master değişmedi. Aşağıdaki eski ölçümlerin yerini aynı kapsamdaki yeni sonuçlar alır.

- PostgreSQL 16, yeni geçici bellek diski, loopback, Alembic 026, sentinel_runtime. 72 geçti, sıfır atlama. Önceden atlanan kanal ve dashboard testleri dahil. Starlette TestClient için httpx kullanımdan kaldırma uyarısı var. İki kullanıcı ve iki kuruluş testi için birleşik kopyada backend/tests/joint_dashboard.py dosyasını pytest komutuna açıkça ekleyin. Bu dosya tek başına #248 üzerinde bulunmayan #247 API’lerini gerektirir.
- Test kapsamı: joint_dashboard.py ile test_notifications_meta_api, test_cases_api, test_events_detections_api, test_licensing_http, test_gcp_connector, test_cloud_connectors, test_policy_revision_http, test_fleet_policy_http, test_commercial_workflow_http, test_notifications, test_channel_adapters ve test_recovery_approval. Gönderici ve dış servisler izole edildi.
- #247 cb58a51 üzerinde düzeltilen arayüz 386/386. Chrome ve Edge yerel senaryoları 4 giriş, 24 gezinme, 4 bildirim. #247 26bfb86 arayüze yalnız Vite tip referansı ekledi. Son ağaçta build, ChannelTour, ServerContracts ve AdminContracts 22/22, Node candidate ve commercial 5/5. Büyük paket uyarısı devam ediyor.
- Bildirim kuyruğunda aynı kanala eşzamanlı test talepleri kanal kilidiyle sıralanır. Durdurulan kanalın dropped sonucu iki dilde gösterilir. Kurtarma onayında işlem, talep sahibi ve yedek kimliği eşleşmelidir.

## Kontrol yöntemi

Frontend dizininde `npm ci`, `npm run build` ve `npm test -- --pool=threads --maxWorkers=3` kullanılır. Vitest varsayılan süreç havuzu bu Windows ortamında çalışmadı. Üretim derlemesinde büyük paket uyarısı bulunuyor.

İzole Chrome kontrolünde rehber, lisans, ilişki grafiği, arama, müdahale özeti, varlıklar ve kuyruk sentetik kayıtlarla açıldı. 390 px TR koyu, 1280 px EN açık ve 780 px EN koyu %200 CSS yakınlaştırmada sayfa genişliği görünüm alanını aşmadı. İleri düğmesinden sonra rehber başlığı odak aldı. Bu test CSS yakınlaştırmasıyla sınırlıdır. Ekran okuyucu, tam kabuk ve gerçek mobil cihaz testi ayrıca gerekir.

Ayrı yerel HTTP kontrolünde /events ilk isteğe 503, sonrakilere 200 döndürdü. Chrome yeniden bağlantı ve canlı durumlarını, sunucudaki özel aramayı, sessiz sensörün 17 dakika önceki son sinyalini ve bekleyen iletileri gösterdi. Gerçek üretim servisine erişilmedi. Video Chrome içinde oynatıldı ve 24 saniye, 1280×720 bilgisi okundu.

## 28 madde

Her satırdaki yerel kanıt, aksi belirtilmedikçe cb10d1d üzerinde 64 dosyada 381/381 test ve derlemeye dayanır. Son sütun açık kabulü gösterir. a312708 üzerinde #249 781d029 sınırları ve informational eklendi, AdminContracts ve Analyst 11/11 ve derleme geçti. Büyük paket uyarısı sürüyor.

cb10d1d üzerinde scripts/commercial_browser.cjs 4/4, #250 c5533bd c4_browser_matrix.cjs 24/24 (Chrome ve Edge, TR/EN, 360/1366, klavye ve azaltılmış hareket), scripts/notification_browser.cjs 4/4 (Chrome TR/EN 390/1366, klavyeyle Teams ve SendGrid, tekil sonuç). Tarayıcı istekleri izole edildi. Bu sonuçlar sağlayıcı veya saha kabulü değildir.

a312708 ve #241 7581487, #229 bfa3ba7, #220 5ed2145, #215 d9011f7 ayrı yerel a75dafd ağacında Modal, Tabs, Help, SystemHealth ve Operations 35/35 geçti. Bu PR’lar #248 dalına eklenmedi.


| Kayıt | Yerel kanıt | Kalan kabul veya bağımlılık |
|---|---|---|
| C3-01 | 76328cc, BentoOverview ve DashboardLayout, kullanıcı ve kuruluş bazlı düzen. | Yerel geçti. |
| C3-02 | 76328cc, DashboardLayout klavye ve sürükleme. | Yerel geçti. Yardımcı teknoloji C3-14 kapsamında. |
| C3-03 | Feed, Commercial.test ve yerel HTTP kesintisi. Duraklatma, devam, tekrar deneme, istek süresi ve tekilleştirme. | Gerçek akışta gecikme ve kesinti ölçümü. |
| C3-04 | EventViews tarayıcı görünümü, ServerSearches özel sunucu kaydı, listeleme, çalıştırma ve silme. Explore ekip seçimi rol kontrollü yerel simülasyon. | 026 ile başka kullanıcı çalıştırdı, silemedi. Kuruluş dışı okuma reddedildi. Yerel API geçti. |
| C3-05 | Explore.test olay sırası, kanıt ve kırpılmış vaka notunu doğrular. [AI-04 vaka durumu 8/8](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/39#issuecomment-8100988414) d0b5374 içindir. | PostgreSQL olay listeleme, bulgudan vaka, not yazma ve yeniden okuma geçti. Tek tarayıcı oturumunda tüm zincir açık. |
| C3-06 | Investigation grafiği ve yedi sütunlu tablo aynı kullanıcı filtresini ve kanıt seçimini kullanır. CommercialAcceptance 1.000 kayıt. | Ekran okuyucuda bağlantı adları ve sıra. |
| C3-07 | Operations.test 10.000 olay, 12 bağlantılık sayfa. Assets 25 ayrıntıyla açılır ve genişletilir. | Üretim ölçeğinde cihaz ve ağ ölçümü. |
| C3-08 | Rehber odağı, komut paleti ve modal testleri. | a75dafd geçti. Nihai birleşik SHA üzerinde tekrar. |
| C3-09 | Yönetici ve analist için 22 vakada sayfalama ve atananlar filtresi. Denetçi iş kuyruğunu açamaz. | Test hesaplarında rol ve kuyruk geçti. Gerçek kullanıcı kabulü açık. |
| C3-10 | Scale.test 2.000 arama sonucu, 25 satır ve 60 saniye eskime. Kanal ve sağlık hata dönüşü testleri. | Ekran bazında gerçek süre ve bellek profili. |
| C3-11 | Scale.test iki temada sonuç metninin kontrastını ve yazı boyutunu kontrol eder. Metinle durum gösterilir. | Tüm temalarda bütün kontrol durumlarının kontrast incelemesi. |
| C3-12 | Üç görünümde yedi bileşen. Investigation.layout hareket tercihi. | Tam uygulamada kalan ekranlar. |
| C3-13 | Arama ve zaman çizelgesi çevirileri, bildirim ve lisans durumları, sabit API değerleri ve saat dilimi testleri. | Uygulama genelinde hata metinleri ve saat dilimleri. |
| C3-14 | Klavye testleri, tablo başlıkları ve %200 CSS kontrolü. | NVDA veya eşdeğeri, gerçek tarayıcı yakınlaştırması ve mobil yardımcı teknoloji. |
| C3-15 | Welcome gereksinimler, engelli depolama, veri yokluğu, örnek vaka ve kullanıcının seçimiyle gerçek kuyruğa geçiş. | Yeni kullanıcıyla ilk vaka görevi. |
| C3-16 | Sensör kayıt listesi ve PUT teslim politikası. Aralık ve eşleşen kanal yanıtı sınanır. | AdminContracts TR/EN toplu PUT, farklı cihaz listesi reddi, policy_revision ve policy_applied_at geçti. İmzalı eşleşen revizyon ve yeniden bağlantı PostgreSQL testleri geçti. Saha filosu açık. |
| C3-17 | GCP proje, hizmet hesabı ve çok satırlı anahtar sözleşmesi. Hata sonrası yeniden deneme ve sentetik önizleme. | GCP ve bulut bağlayıcı testleri geçti. Yetkili sağlayıcı kabulü açık. |
| C3-18 | Kural karşılaştırma, önceki sürüm önizleme, beklenen sürüm ve onaylı etkinleştirme. Yerel editör simülasyon. | POST versions, önizleme, etkinleştirme ve geri dönüş 026 üzerinde geçti. |
| C3-19 | Müdahale kapsamı, süre, bekleyen kaldırma ve sensör sonucu. İptal ve geri alma yalnız izin verilen simülasyon tiplerinde. | Yetkili ayrı ortamda gerçek sensör teyidi. |
| C3-20 | Sistem saati üzerinden son sinyal ve bağlayıcı gecikmesi. Son 24 saatte bekleyenler ve hata sayısı. | #215 ve PostgreSQL işçi kontrolü geçti. Dış sağlayıcı teyidi C2-27 kapsamında. |
| C3-21 | ManagementLab yedek, güncelleme ve onaylı geri yükleme simülasyonu. | 026 üzerinde talep, yeniden deneme, öz onay reddi, ikinci yönetici onayı, tekrar reddi ve kalıcılık geçti. #247 yalnız denetim kaydı tutar. Yetkili operatör, hedef ve yedek envanteri gerekir. |
| C3-22 | #247 yönetici lisans GET/POST, yetki, cihaz sayısı, paket, dönem, sona erme ve hata durumları. | Yerel lisans API testleri geçti. Müşteri lisansı açık. Müşteri ve ödeme sağlayıcısı simülasyonda. |
| C3-23 | AccountLab.test iki dilde kanıt, belirsizlik ve oy. Assistant.test kaynak ilişkilendirme ve vaka geri bildirimi. | Canlı hizmetin iki dilde bağımsız kabulü. |
| C3-24 | Özet ve lisans için CSV, Excel XML ve tarayıcıdan PDF yazdırma. Rol, bozuk veri, formül ve metin kaçış testleri. | Excel ve PDF okuyucuda nihai dosya kabulü. |
| C3-25 | Help ve CommercialAcceptance onaydan önce indirme yok, ham hata maskeli, konu değişince onay sıfırlanır. | Yerel JSON teslimi. Harici destek sağlayıcısına gönderim yapılmadı. |
| C3-26 | Mevcut kurulum, yönetici, analist rehberleri ve sessiz video korundu. Türkçe ve İngilizce VTT mevcut. | İnsanla altyazı zamanlaması ve içerik değerlendirmesi. |
| C3-27 | Help içindeki oturumluk süre, başarı ve erişilebilirlik formu test edildi. | İlk kez kullanan gönüllü yönetici ve analist gerekli. Sentetik sonuçlar sayılmaz. |
| C2-27 | Teams Adaptive Card, SendGrid HTTPS, test delivery_id ve yönetici GET /notification-channels/{channel_id}/tests/{delivery_id}. MockTransport 9/9. PostgreSQL kuyruğu, ayrı kanal ve kuruluş sınırı, sent ve dropped geçti. | Yetkili dört kanal ve alıcı teyidi açık. sent sağlayıcı kabulüdür. Gerçek mesaj gönderilmedi. |

## Devir

AI-01 güncel arayüzü ayrı birleşik adaya almalı. AI-02 sözleşmesi [#39](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/39#issuecomment-8102219360) üzerinden bağlandı. AI-01 cb58a51 arayüze bağlandı. 9661953 ServerContracts 10/10 ve build geçti. Önceden atlanan iki test birleşik PostgreSQL 16 koşusunda geçti. AI-04 güncel commit için bağımsız kabul yapmalı. Yetkili kullanıcılar dış kontrolleri tamamlayana kadar maddeler otomatik kapatılmamalı.
