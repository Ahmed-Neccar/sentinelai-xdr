# AI-03 · Dashboard V2 kabul kaydı

[Görev listesi](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/188#issuecomment-8100129263) · [PR #248](https://github.com/Ahmed-Neccar/sentinelai-xdr/pull/248) · [AI-01 sözleşme sınırları](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/188#issuecomment-8101047935)

Temel sürüm eb31bb5. #251 f535eb2 doğrulama adayı yalnız #248 d0b5374 sürümünü içerir. Yeni arayüzün kabulü için güncel #248 ile #247 birlikte doğrulanmalı. Buradaki kontroller ticari yayın onayı vermez.

## Kontrol yöntemi

Frontend dizininde `npm ci`, `npm run build` ve `npm test -- --pool=threads --maxWorkers=3` kullanılır. Vitest varsayılan süreç havuzu bu Windows ortamında çalışmadı. Üretim derlemesinde büyük paket uyarısı bulunuyor.

İzole Chrome kontrolünde rehber, lisans, ilişki grafiği, arama, müdahale özeti, varlıklar ve kuyruk sentetik kayıtlarla açıldı. 390 px TR koyu, 1280 px EN açık ve 780 px EN koyu %200 CSS yakınlaştırmada sayfa genişliği görünüm alanını aşmadı. İleri düğmesinden sonra rehber başlığı odak aldı. Bu test CSS yakınlaştırmasıyla sınırlıdır. Ekran okuyucu, tam kabuk ve gerçek mobil cihaz testi ayrıca gerekir.

Ayrı yerel HTTP kontrolünde /events ilk isteğe 503, sonrakilere 200 döndürdü. Chrome yeniden bağlantı ve canlı durumlarını, sunucudaki özel aramayı, sessiz sensörün 17 dakika önceki son sinyalini ve bekleyen iletileri gösterdi. Gerçek üretim servisine erişilmedi. Video Chrome içinde oynatıldı ve 24 saniye, 1280×720 bilgisi okundu.

## 26 madde

| Kayıt | Yerel kanıt | Kalan kabul veya bağımlılık |
|---|---|---|
| C3-03 | Feed, Commercial.test ve yerel HTTP kesintisi. Duraklatma, devam, tekrar deneme, istek süresi ve tekilleştirme. | Gerçek akışta gecikme ve kesinti ölçümü. |
| C3-04 | EventViews tarayıcı görünümü, ServerSearches özel sunucu kaydı, listeleme, çalıştırma ve silme. Explore ekip seçimi rol kontrollü yerel simülasyon. | Sunucuda ekip paylaşım sözleşmesi yok. |
| C3-05 | Explore.test olay sırası, kanıt ve kırpılmış vaka notunu doğrular. [AI-04 vaka durumu 8/8](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/39#issuecomment-8100988414) d0b5374 içindir. | Son sürümde olaydan notun tekrar okunmasına kadar birleşik test. |
| C3-06 | Investigation grafiği ve yedi sütunlu tablo aynı kullanıcı filtresini ve kanıt seçimini kullanır. CommercialAcceptance 1.000 kayıt. | Ekran okuyucuda bağlantı adları ve sıra. |
| C3-07 | Operations.test 10.000 olay, 12 bağlantılık sayfa. Assets 25 ayrıntıyla açılır ve genişletilir. | Üretim ölçeğinde cihaz ve ağ ölçümü. |
| C3-08 | Rehber odağı, komut paleti ve modal testleri. | #241, #229, #220 ayrı PR. Birleşim sonrası odak regresyonu. |
| C3-09 | Yönetici ve analist için 22 vakada sayfalama ve atananlar filtresi. Denetçi iş kuyruğunu açamaz. | Gerçek iki rol ile kabul. |
| C3-10 | Scale.test 2.000 arama sonucu, 25 satır ve 60 saniye eskime. Kanal ve sağlık hata dönüşü testleri. | Ekran bazında gerçek süre ve bellek profili. |
| C3-11 | Scale.test iki temada sonuç metninin kontrastını ve yazı boyutunu kontrol eder. Metinle durum gösterilir. | Tüm temalarda bütün kontrol durumlarının kontrast incelemesi. |
| C3-12 | Üç görünümde yedi bileşen. Investigation.layout hareket tercihi. | Tam uygulamada kalan ekranlar. |
| C3-13 | Arama ve zaman çizelgesi çevirileri, bildirim ve lisans durumları, sabit API değerleri ve saat dilimi testleri. | Uygulama genelinde hata metinleri ve saat dilimleri. |
| C3-14 | Klavye testleri, tablo başlıkları ve %200 CSS kontrolü. | NVDA veya eşdeğeri, gerçek tarayıcı yakınlaştırması ve mobil yardımcı teknoloji. |
| C3-15 | Welcome gereksinimler, engelli depolama, veri yokluğu, örnek vaka ve kullanıcının seçimiyle gerçek kuyruğa geçiş. | Yeni kullanıcıyla ilk vaka görevi. |
| C3-16 | Sensör kayıt listesi ve PUT teslim politikası. Aralık ve eşleşen kanal yanıtı sınanır. | Cihaz uygulama teyidi, gerçek filo ve toplu dağıtım API’si. |
| C3-17 | GCP proje, hizmet hesabı ve çok satırlı anahtar sözleşmesi. Hata sonrası yeniden deneme ve sentetik önizleme. | #247 ve yetkili sağlayıcıyla uçtan uca kabul. |
| C3-18 | Kural karşılaştırma, önceki sürüm önizleme, beklenen sürüm ve onaylı etkinleştirme. Yerel editör simülasyon. | Yeni sürüm yazma API’si yok. Gerçek kural değişmedi. |
| C3-19 | Müdahale kapsamı, süre, bekleyen kaldırma ve sensör sonucu. İptal ve geri alma yalnız izin verilen simülasyon tiplerinde. | Yetkili ayrı ortamda gerçek sensör teyidi. |
| C3-20 | Sistem saati üzerinden son sinyal ve bağlayıcı gecikmesi. Son 24 saatte bekleyenler ve hata sayısı. | #215 ve birleşik arka uçla doğrulama. |
| C3-21 | ManagementLab yedek, güncelleme ve onaylı geri yükleme simülasyonu. | AI-01 yerel betik kullanıyor. Uzak işlem API’si yok. |
| C3-22 | #247 yönetici lisans GET/POST, yetki, cihaz sayısı, paket, dönem, sona erme ve hata durumları. | Yetkili imzalı lisans ile doğrulama. Müşteri ve ödeme sağlayıcısı simülasyonda. |
| C3-23 | AccountLab.test iki dilde kanıt, belirsizlik ve oy. Assistant.test kaynak ilişkilendirme ve vaka geri bildirimi. | Canlı hizmetin iki dilde bağımsız kabulü. |
| C3-24 | Özet ve lisans için CSV, Excel XML ve tarayıcıdan PDF yazdırma. Rol, bozuk veri, formül ve metin kaçış testleri. | Excel ve PDF okuyucuda nihai dosya kabulü. |
| C3-25 | Help ve CommercialAcceptance onaydan önce indirme yok, ham hata maskeli, konu değişince onay sıfırlanır. | Yerel JSON teslimi. Harici destek sağlayıcısına gönderim yapılmadı. |
| C3-26 | Mevcut kurulum, yönetici, analist rehberleri ve sessiz video korundu. Türkçe ve İngilizce VTT mevcut. | İnsanla altyazı zamanlaması ve içerik değerlendirmesi. |
| C3-27 | Help içindeki oturumluk süre, başarı ve erişilebilirlik formu test edildi. | İlk kez kullanan gönüllü yönetici ve analist gerekli. Sentetik sonuçlar sayılmaz. |
| C2-27 | Slack ve Telegram kanal durumu, Teams ve e-posta desteğinin bulunmadığı bilgisi, eskime ve onaylı test kuyruğu. | Teams/e-posta şeması, tekil teslim kimliği ve yetkili dört kanal doğrulaması. Test mesajı gönderilmedi. |

## Devir

AI-01 güncel arayüzü ayrı birleşik adaya almalı. AI-02 teslim politikasının cihaz tarafındaki doğrulama biçimini teyit etmeli. AI-04 güncel commit için bağımsız kabul yapmalı. Yetkili kullanıcılar dış kontrolleri tamamlayana kadar maddeler otomatik kapatılmamalı.
