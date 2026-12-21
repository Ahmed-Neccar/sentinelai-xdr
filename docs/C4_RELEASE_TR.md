# Commercial 1.0 yerel prova

Depo kökünde `node scripts/c4_release.cjs` çalıştırın. Her prova önceki
çıktıları ve geçici açık anahtarı yeniler. Ardından
`node --test scripts/test_c4_release.cjs` çalıştırın.
SBOM yerel kilitleri ve isteğe bağlı ML listesini içerir. Kaynak paketi
HEAD içindeki uygulama kaynaklarını ve bağımlılık girdilerini kapsar.
Kirli çalışma ağacında ikisi farklı olabilir. Yayın öncesi temiz kopyada
iki bağımsız derlemenin SHA-256 değerlerini karşılaştırın.
Prova çıktıları yereldir ve dağıtıma alınmaz.

## Sürüm kararı önerisi

Haftalık incelemede 17 adayın her biri için SBOM bom-ref değerini ref,
hedef sürümü target alanına koyarak JSON dizisini komuta ilk argüman verin.
Sınıflandırma ön elemedir. Yama için regresyon, küçük sürüm için ayrıca
entegrasyon, ana sürüm ve 0.x için ayrıca geçiş ve geri dönüş testi gerekir.
Ön sürümleri elle inceleyin. Kilitleri ve SBOM'u birlikte yenileyin.
Ürün sürümünde uyumsuz API ana sürümü, geriye uyumlu özellik küçük
sürümü, düzeltme yama sürümünü artırır. Başarısız kontrolde yayını durdurun.

## Anahtar işletimi

Prova özel anahtarı yalnız bellekte tutulur. Üretimde sürüm sorumlusu
dışarı aktarılamayan Ed25519 anahtarını yönetir. İkinci yetkili kaynak
commit'ini ve paket özetini onaylar. Açık anahtar parmak izini bağımsız
güvenilir kanaldan sabitleyin. Paketle gelen açık anahtar tek başına
güven sağlamaz. İmzayı ve beklenen commit'i açmadan önce doğrulayın.
İşlem kaydına anahtar kimliği, özet, onaylayan ve UTC zamanı girin.
Yıllık rotasyonda yeni anahtarı önceden dağıtın. Şüphede imzalamayı
durdurun, anahtarı iptal edin, P1 açın ve etkilenen sürümleri temiz
kaynaktan yeniden üretip yeni anahtarla imzalayın.

## Özel bildirim ve iletişim

Önerilen giriş GitHub Security sekmesindeki özel güvenlik bildirimi.
Bakımcı etkinleştirip erişimi sınayana dek kanal doğrulanmamıştır.
Açık Issue kullanmayın. Sürüm, etki ve kişisel veriden arındırılmış
örneği özel iletin. Yerel route işlevi yalnız sentetik kayıtları yönlendirir.

| Öncelik ve etki | İlk yanıt | Düzeltme | Durum aralığı |
|---|---:|---:|---:|
| P1 aktif olay veya kritik etki | 1 sa | 24 sa | 4 sa |
| P2 yüksek | 4 sa | 72 sa | 12 sa |
| P3 orta | 24 sa | 30 gün | 7 gün |
| P4 düşük | 48 sa | 90 gün | 14 gün |

Süreler alımdan itibaren kesintisiz işler. Güvenlik lideri bildirene
özel yanıt verir, teknik sorumlu atar ve P1'de bakımcıyı hemen çağırır.
Her aralıkta etkilenen sürümleri, geçici önlemi ve sonraki UTC güncellemesini
bildirir. Gecikme riskinde bakımcıya yeni hedef ve gerekçe iletir.
Bakımcı onayıyla etkilenen müşterilere özel duyuru yapılır. Düzeltme
doğrulanınca sürüm, güncelleme adımları ve kalan risk paylaşılır.
