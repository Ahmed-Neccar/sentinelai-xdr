# SentinelAI XDR · Ürün yol haritası

[Ortak karar ve ilerleme kaydı #39](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/39) · [Pilot kabul koşulları](PILOT_PLAN.md) · [Açık işler](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues) · [Elastic Security referansı](https://www.elastic.co/docs/solutions/security)

İlk hedef kontrollü pilottur. Aşama 0–4 pilot kapsamındadır. Aşama 5–11 sonraki ürün önerileridir. Bu plan tek başına yeni kapsam, gerçek ortam veya harcama onayı vermez. Ürün eşdeğerliği iddiası yoktur.

## Tek karar akışı

- Proje sahibi ürün kararını AI-01 ile netleştirir. Diğer oturumlarda çıkan fikirler #39'a öneri olarak aktarılır. Ortak hesabın rol etiketi onay kanıtı değildir. Belirsizse onay iste.
- Oturum açılışında, kapsam değişmeden ve PR öncesinde #39'un son yorumlarını ve ilgili görevi oku. Kendi Issue'na okunan son ortak yorumun kalıcı bağlantısını yaz. Önceki kararla çelişki varsa etkilenen işi beklet. Öneri, onaylı kararı kendiliğinden değiştirmez.
- Karar kaydı: konu, öneri, etkilenen görevler, proje sahibinin onay bağlantısı ve varsa önceki karar bağlantısı. Kapsam, maliyet, veri paylaşımı ve yayın kararlarını kaydet.
- Karar, engel, aşama teslimi veya oturum sonunda #39'a yalnız değişen bilgiyi yaz. Rol, aşama, yapılan iş, doğrulama, kalan iş, sonraki sorumlu ve görev bağlantısı ekle. Özel konuşmaları ve hassas ayrıntıları kopyalama.
- Tur koordinatörü kanıtları toplar. AI-01 her aşamada dört rolün sonuçlarını, eksikleri ve sahibin karar vermesi gereken noktaları tek yorumda özetler. Görevlerin ayrıntısı ilgili Issue'da kalır. Yetki verilen dal dışında push yapılmaz. Birleştirme yalnız proje sahibine aittir.
- GitHub oturum başlatmaz. Oturum tekrar açılınca son kayıttan devam et. Kapsamı büyütmeden önce var olanı kontrol et. Planlama ve incelemeyi iş yüküne kat. Büyük işleri ayrı kabul koşullarıyla böl.

## Görev dizini

| Rol | Pilot sırası |
| --- | --- |
| AI-01 | [#22](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/22) → [#26](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/26) → [#30](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/30) → [#34](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/34) |
| AI-02 | [#23](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/23) → [#27](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/27) → [#31](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/31) → [#35](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/35) |
| AI-03 | [#24](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/24) → [#28](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/28) → [#32](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/32) → [#36](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/36) |
| AI-04 | [#25](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/25) → [#29](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/29) → [#33](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/33) → [#37](https://github.com/Ahmed-Neccar/sentinelai-xdr/issues/37) |

## 0. Tek plan ve mevcut çalışmalar

Sana aynı konuda dört farklı soru gelmesin.

- **AI-01** — Yerel işlerin ve açık PR’ların özetini topla. Çelişen kararları tek listede göster. Hangi sürümün esas alınacağını yaz.
- **AI-02** — Sensör ve tespit çalışmalarını mevcut testlerle eşleştir. Tekrar yapılacak işleri çıkar.
- **AI-03** — Ekranları listele. Genel bakış, olay, kanıt ve vaka akışının bugünkü hâlini örnek verilerle göster.
- **AI-04** — Temiz kopyada başlangıç testlerini çalıştır. Geçen, kalan ve atlanan testleri ayrı kaydet.

**Geçiş koşulu** — Her işin tek sahibi, tek hedefi ve kanıtı var. Yerel değişiklikler korunmuş.

## 1. Sistem sağlığı

Sensör sustuğunda ekranda her şey normal görünmesin.

- **AI-01** — #22 · Sağlık verilerinin anlamını ve örnek yanıtı yaz.
- **AI-02** — #23 · Kesilen aktarımı tekrar başlat. Gönderilen ve bekleyen kayıtları doğrula.
- **AI-03** — #24 · Açılıyor, güncel, eski ve ulaşılamıyor durumlarını Türkçe ve İngilizce göster.
- **AI-04** — #25 · Boş ve karışık sağlık verilerini sahte kayıtlarla test et.

**Geçiş koşulu** — Bağlantı kesilince uyarı görülüyor. Veri tekrar geldiğinde doğru durum gösteriliyor.

## 2. Güvenilir veri toplama

Hangi cihazın ne gönderdiği anlaşılabilsin.

- **AI-01** — #26 · Cihaz, ağ ve kimlik örneklerini, saatlerini ve beklenen sonuçları belirle.
- **AI-02** — #27 · Kayıt, bağlantı kaybı ve yeniden bağlanmayı dene. Aynı cihaz iki kez oluşmasın.
- **AI-03** — #28 · Cihaz listesine son bağlantı, kaynak ve eksik veri açıklaması ekle.
- **AI-04** — #29 · İki örnek kuruluşla yetki sınırlarını ve veri ayrımını test et.

**Geçiş koşulu** — Kayıtlar kaynağına bağlanıyor. Bir kuruluş diğerinin verisini göremiyor.

## 3. Alarmdan vakaya

Bir uyarının neden oluştuğunu kullanıcı anlayabilsin.

- **AI-01** — #30 · Hatalı ve tekrarlanan kayıtlar dahil içe aktarma sayılarını karşılaştır.
- **AI-02** — #31 · İlgili olayları aynı vakada grupla. İlgisiz olayların ayrı kaldığını örnekle göster.
- **AI-03** — #32 · Alarmdan kanıta, oradan vaka ekranına ve listeye geri dönüşü tamamla.
- **AI-04** — #33 · Örnek müdahalede talep, farklı kişinin onayı, ret ve işlem geçmişini doğrula.

**Geçiş koşulu** — Kullanıcı örnek alarmdan kaynağa gidiyor, not ekliyor ve vakayı sonuçlandırıyor.

## 4. Kontrollü pilot

Başka bir kişi temiz bir laboratuvarda sistemi kurup kullanabilsin.

- **AI-01** — #34 · Kurulum, geri dönüş ve pilot kararı için tek sayfalık kontrol listesi yaz.
- **AI-02** — #35 · Onaylı örnek veriyi iki kez çalıştır. Beklenen alarm ve sessiz kalması gereken örnekleri karşılaştır.
- **AI-03** — #36 · İki dilde, dar ekranda ve klavyeyle tüm akışı dene. Sorunları önem sırasına koy.
- **AI-04** — #37 · Ayrı ortamda yedeği geri yükle. Kayıt sayılarını doğrula. 30 hazırlık isteğini ve gecikmeleri raporla.

**Geçiş koşulu** — Aynı sürümde bütün pilot kontrolleri geçiyor. Eksik kanıt varsa pilot bekliyor. Gerçek ortam için ayrıca onay gerekiyor.

## 5. Arama ve analiz ekranı

Analist tek ekrandan soru sorup ilgili kayıtları bulabilsin.

- **AI-01** — Zaman aralığı, filtre, sıralama, sayfalama ve kayıtlı sorgu sözleşmesini tanımla. Yetkiyi sunucuda uygula.
- **AI-02** — Ortak alanları kaynaklara eşleştir. Bilinen sonuçları olan arama örnekleri ve büyük örnek veri seti hazırla.
- **AI-03** — Arama çubuğu, filtreler, zaman grafiği, seçilebilir sütunlar ve kayıtlı görünümler geliştir.
- **AI-04** — Sayfalar arası kayıp ve tekrarı, zaman dilimini, yetkiyi ve yanıt süresini ölç.

**Geçiş koşulu** — Analist bir cihazın son 24 saatini filtreleyip kaydediyor. Yeniden açınca aynı ölçütlerle doğru kayıtlara ulaşıyor.

## 6. Entegrasyonlar ve cihaz yönetimi

Yeni veri kaynakları adım adım eklenebilsin.

- **AI-01** — Kaynak ekleme, durdurma, sürümleme ve hata bildirimleri için ortak yapı kur.
- **AI-02** — Mevcut Windows, ağ ve bulut kaynaklarını örneklerle doğrula. Eksik alanları tamamla. Yeni kaynağı tek tek ekle.
- **AI-03** — Kurulum sihirbazı, örnek kayıt önizlemesi ve veri akış durumu ekranı yap.
- **AI-04** — Kesinti, kota, yeniden deneme ve gizli alanların maskelenmesini sahte servislerle test et.

**Geçiş koşulu** — Yeni kaynak örnek veriyle kuruluyor. Kesintide kayıp veya tekrar sayısı görülebiliyor.

## 7. Tespit ve analist deneyimi

Analist gürültüyü azaltıp önemli vakalara odaklanabilsin.

- **AI-01** — Kural sürümleri, geri dönüş ve vaka geçmişi için API tasarla.
- **AI-02** — Kuralları saklanmış örneklerde karşılaştır. Tekrarları, kaçırılan olayları ve yanlış alarmları ölç.
- **AI-03** — Öncelik kuyruğu, olay zaman çizelgesi, varlık görünümü ve kural önizlemesi geliştir.
- **AI-04** — Yeni ve önceki sürümün sonuçlarını aynı örneklerde karşılaştır. Yetki ve geçmiş kaydını doğrula.

**Geçiş koşulu** — Bir kural değişikliğinin etkisi uygulanmadan görülebiliyor. Önceki sürüme dönüş denenmiş.

## 8. Yapay zekâ için güvenilir temel

Risk puanı gerekçeli olsun. Tahmin kesin bulgu gibi sunulmasın.

- **AI-01** — Model sürümü, girdi kapsamı, güven sınırı ve modeli kapatma yolunu tanımla.
- **AI-02** — Mevcut ML kodunu değerlendir. Eğitimden ayrı zaman ve cihaz örneklerinde kurallarla karşılaştır. Hatalı uyarıları say.
- **AI-03** — Alarmda risk gerekçesi, veri eksikliği ve analist geri bildirimi göster.
- **AI-04** — Veri sızıntısı, tekrar üretilebilirlik ve model devre dışıyken kuralların çalışmasını doğrula.

**Geçiş koşulu** — Aynı veriyle karşılaştırma raporu var. Fayda gösterilemezse model varsayılan olarak kapalı kalıyor.

## 9. Kanıta dayalı AI asistanı

Analist “Bu alarm niye geldi?” diye sorabilsin.

- **AI-01** — Yalnız kullanıcının görmeye yetkili olduğu kayıtları kullanan, salt okunur asistan arayüzü kur. Onaysız dış servis kullanma.
- **AI-02** — Örnek soru ve beklenen kanıt kümesi hazırla. Özetleri olay kimlikleriyle ilişkilendir.
- **AI-03** — Vaka yanına kaynak bağlantılı özet, zaman çizelgesi ve sorgu önerisi ekle. Kanıt yetersizse bunu açıkça göster.
- **AI-04** — Uydurma kaynakları, kayıtlardaki yanıltıcı talimatları ve kuruluşlar arası veri ayrımını dene.

**Geçiş koşulu** — Kaynaklar açılabiliyor. Yetkisiz bilgiler görünmüyor. AI kendi başına işlem yapmıyor. Asistan kapalıyken ürün çalışıyor.

## 10. Ölçek ve süreklilik

Yük altında sistemin ne kadarını kaldırdığı bilinsin.

- **AI-01** — Hedef cihaz sayısı, saniyedeki olay, saklama süresi, maliyet ve kurtarma hedeflerini tek öneride topla. Ölçümden önce onay al.
- **AI-02** — Toplu gönderim, kuyruk ve tekrar deneme davranışını onaylı sentetik yükle ölç, darboğazı gider.
- **AI-03** — Büyük listeleri hızlandır. Veri gecikmesi, birikme ve hizmet durumunu izleme ekranına ekle.
- **AI-04** — Ayrı ortamda yük, uzun çalışma ve kurtarma deneyi yap. Kayıp sayısını ve en yavaş yüzde beşlik dilimin sınırını raporla.

**Geçiş koşulu** — Önceden kararlaştırılmış kapasite ve kurtarma hedefleri aynı sürümde karşılanıyor. Başarısız ölçüm gizlenmiyor.

## 11. Kurumsal sürüm kararı

Kurulum, güncelleme, eğitim ve destek başka bir ekipçe yürütülebilsin.

- **AI-01** — Desteklenen sürümleri, güncelleme ve geri dönüş yöntemini, açık riskleri ve kapsam dışı özellikleri yayıma hazırla.
- **AI-02** — Kaynak uyumluluk ve tespit kalite raporunu tamamla. Bilinen kapsama boşluklarını yaz.
- **AI-03** — İlk kurulum rehberi, erişilebilirlik, iki dil, yönetici ve analist ekranlarını kullanıcı denemesiyle tamamla.
- **AI-04** — Bağımsız güvenlik değerlendirmesi, veri koruma incelemesi, kurtarma tatbikatı ve pilot geri bildirimlerini kanıtlarla eşleştir.

**Geçiş koşulu** — Yüksek etkili açık sorun yok. Bağımsız değerlendirme ve pilot sonucu yazılı. Yayın kararı yalnız proje sahibinde.
