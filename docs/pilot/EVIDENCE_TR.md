# V3 pilot kanıtını doğrulama ve devir

**Ücretli pilot ve üretim kararı HOLD.** Bu çalışma yalnız ayrılmış, sentetik kapsamı doğrular.
Kimlik bilgilerini, özel anahtarları, özel defteri, kontrol çıktılarını ve ham müşteri kayıtlarını depoya eklemeyin.
Yetkisiz bağlantı, gerçek veri, kuruluşlar arası görünürlük, beklenmeyen dış etki veya uzlaşmayan kayıt görüldüğünde durun.

## Teknik kanıt

Aynı Git ağacına ait PR ve master kayıtlarını ayrı tutun. Her çalıştırmada baş SHA, test edilen checkout, ağaç ve iş sonucunu kaydedin. Önceki sürümün 19/19 beyanı bu sürüm için sonuç oluşturmaz.

| Kaynak | Ölçülen | Açık sınır |
| --- | --- | --- |
| [CI](../../.github/workflows/ci.yml) | API, iki kuruluş, ayrı Redis, PostgreSQL şema döngüsü, sensör, arayüz, paket kontrolleri | Müşteri kurulumu ve gerçek olay yok |
| [İzole kabul](../../.github/workflows/pilot-acceptance.yml) | 35 dakika sentetik DB yazımı, 66.000 kimlik, 100 arama, simülasyon geçmişi ve kayıp ACK | Uçtan uca kaynak hızı, sürekli servis ve SLA açık |
| [Pilot kanıtı](../../.github/workflows/pilot-evidence.yml) | Geçici PG16, ayrı iki GitHub işi, paket ve lisans inceleme kayıtları, Windows simülasyonu | Ticari anahtar, canlı işletim ve insan kararı yok |
| [Bağımlılık taraması](../../.github/workflows/security.yml) | Ana Python kilitleri, isteğe bağlı ML çözümlemesi, iki npm kapsamı | İşletim sistemi, sürücü, lisans ve özel dağıtım incelemesi ayrı |
| [Kuyruk](../../scripts/pilot_evidence/test_queue.py) | Geçersiz boyutta sıfır gönderim ve bayt korunumu, geçici okuma hatası, üç ayrı süreçten tekrar | Gerçek kesinti, disk hasarı ve güç kaybı senaryoları açık |

### Kurtarma ve kurulum

- Kaynak işinde PostgreSQL 16 yalnız geçici Unix soketi kullanır. İki kuruluş için 150 sentetik kayıt üç kez yeniden başlatılır ve tekrar gönderilir. Kimlik ve içerik eşleşmeden arşiv üretilmez.
- İkinci iş, birinci işin yayımladığı açık anahtar ve özetle deneme imzasını doğrular. Özel anahtar aktarılmaz. İki temiz geçici dizinde dört yönetim modülü kurulur, yükseltilir ve geri alınır. Geçici dizinin kaldırılması yerel ürün kaldırıcı testi sayılmaz.
- İkinci PostgreSQL kümesi örnek tabloyu geri yükler. Bir geç kayıt ve altı silme kararı iki kez uygulanır. Beklenti 70 ve 75 kayıt, yeni CSV'ler ve ayar eşleşmesidir. Deneme verileri sabittir. İşlem günlüğünden otomatik kurtarma, tam ürün yedeği ve müşteri verisi yoktur.
- RPO, deneme arşivinden kesinti işaretine kadar geçen süredir. RTO, bu işaretten ikinci işte içerik doğrulamasına kadar geçen süredir. Ayrı CI saatleri kullanılır. 24 saat ve 60 dakika deneme üst sınırlarıdır. Gerçek kurtarma sözleşmesini bağımsız operasyon ve anahtar sorumluları onaylar.
- GitHub'daki sentetik arşiv bir günlük, metinsiz lisans makbuzu yedi günlük saklama talebiyle oluşturulur. Yeniden çalıştırmada aynı denemedeki kaynak ve hedef işleri birlikte koşulmalıdır. Bir önceki denemenin dosyasını taşımayın.
- Windows kanıtı geçici dosya denetimleri, çevrimdışı hizmet modeli, sahte denetleyici, etkisiz MSI içeriği, görev tanımı ayrıştırma ve tarayıcıda pasif iletişim durumlarını kapsar. Kayıtlı gerçek görev, işletim sistemi izinli etkileşimli onay, imzalı yerel kurulum ve kaldırma için ayrıca yetkili inceleme gerekir. [Geçiş rehberi](../RC2_SENSOR_CREDENTIALS.md) geçerlidir.

## Lisans ve kaynak

Depo kökünden, yalnız yetkili paket incelemesinde çalıştırın. Çıktı yeni ve özel bir dizine gider.

```text
python -m scripts.pilot_evidence.notices --collect ../private-notices
```

Araç paket kurmadan resmî npm, PyPI ve sabitlenmiş yayımlayıcı kaynaklarından okur. Arşivlerin özeti [girdi listesi](../../scripts/pilot_evidence/notice_inputs.json) ile eşleşmelidir. Bu liste ilk kez [53199799032](https://github.com/Ahmed-Neccar/sentinelai-xdr/actions/runs/53199799032) çalıştırmasındaki arşivlerle oluşturuldu. Kilit veya kapsam değişirse yeniden inceleyin. İsteğe bağlı ML paketlerinin örnek arşivleri, tüm platformların geçişli bağımlılıkları için kilit sağlamaz.

`receipts.json` kaynak, köken, arşiv ve UTF-8 metin özetlerini içerir. `NOTICE.private.txt` özel taslaktır. Sonundaki `--require-direct` seçeneği, yalnız doğrudan ve etiketli metin kabul edilen kontrolü etkinleştirir. Normal toplama sonucunun başarılı olması dağıtım izni vermez. [Asıl uyum kaydı](../../scripts/c4_compliance.json) hukuk kararı alınana kadar korunur.

| Değer | İnceleme kararı |
| --- | --- |
| direct | İncelenen arşivde metin bulundu. Sınıflandırıcı veya uzun açıklama tek başına lisans kararı vermez. |
| source-review | Aynı sürümün ayrı kaynak dağıtımından geldi. Hedef dosyalarla eşleştirin. |
| upstream-review | Sürümle ilişkili yayımlayıcı commitinde bulundu. Paket kapsamını ve ek hükümleri inceleyin. |
| family-review | Aynı sürümlü esbuild veya Rollup üst paketinin metni. Platform ikililerinin kendi haklarını ayrıca doğrulayın. |
| text-missing | Doğrudan metin yok. Yayımlayıcı şartları ve dağıtım kapsamı incelenmeden kapatmayın. |
| unresolved | Kaynak veya özet doğrulanamadı. İş başarısız olur. |

Açık iki özel kayıt için [GSAP 3.15.1](https://github.com/greensock/GSAP/blob/5e6c35ff8eedea12d4f229129def635277d8b0f2/package.json#L66) ve [şartları](https://gsap.com/standard-license/), [lzma 1.5.1](https://github.com/Brooooooklyn/lzma/blob/f164df92d83e095f195d628b1a68a141ae2eb638/package.json) ile Linux ikilisini inceleyin. Etiketten hak türetmeyin. Kaynak mülkiyeti, katkı hakları, Scapy, Npcap, işletim sistemi ve sürücülerin gerçek pakete girişi, kaynak sunma koşulları ve nihai bildirimler hukuk sorumlusunda kalır.

## İsteğe bağlı imza makbuzu

Yalnız kuruluş bu formatı kullanıyorsa geçerlidir. İlk işlem imzalanacak makbuz baytlarını üretir. Son satır sonunu koruyun. Yetkili sürüm yöneticisi bu dosyayı bağımsız imza sisteminde imzalar. İkinci işlem imzayı ve dosya özetlerini çevrimdışı doğrular. İmzalı makbuz yerel işletim sistemi kod imzasının yerine geçmez.

```text
node scripts/pilot_evidence/verify_release.cjs receipt SHA TREE PACKAGE SBOM NOTICE
node scripts/pilot_evidence/verify_release.cjs verify SHA TREE PACKAGE SBOM NOTICE PUBLIC_PEM TRUSTED_FINGERPRINT SIGNATURE
```

SHA ve TREE tam Git kimlikleridir. PUBLIC_PEM yalnız Ed25519 açık anahtardır. TRUSTED_FINGERPRINT bağımsız kanaldan gelen DER SPKI SHA-256 değeridir. SIGNATURE 64 baytlık ayrı imzadır. CI deneme anahtarı kullanılmaz.

## Özgün kayıt defteri

Özel dosyalar kaynak ağacının dışında kalır. Örnekteki TR kapsamını hukuk sorumlusu hedef pazara göre teyit eder. Pazarlar TR, EU ve EEA seçenekleriyle belirtilebilir.

```text
python -m scripts.pilot_evidence.register init ../private-pilot SHA TREE TR
python -m scripts.pilot_evidence.register check ../private-pilot SHA TREE TR --register-sha256 REGISTER_SHA256
```

- `original.json` özgün 19 kabul kimliğini onaylı açıklamalarıyla eşleyen tek JSON nesnesidir. Sahibi tarafından teyit edilmiş dış özeti REGISTER_SHA256 ile ve formdaki original_register_sha256 alanında kullanın.
- `review.json` boş oluşturulur. Kimlikleri, koşulları, beklenen ve gözlenen sonucu, tam SHA ve ağacı, test verisi ve arındırılmış günlük özetlerini, tarihi, inceleyen referansını ve kalan riski kaydedin. Günlükler bu özel klasörün içinde, düz dosya adlarıyla bulunmalıdır.
- İmza, sorumlu ve karar alanlarında yalnız özel kayıt referansı kullanın. Kişisel veri, sır veya ham olay kaydı eklemeyin. Yüksek ve kritik bulgular ile müşteri düzeltmeleri aynı aday üzerinde tekrar doğrulanır.
- Eksik veya çelişkili girdi sıfır dışı çıkış verir. Sıfır çıkış yalnız yapısal uygunluğu gösterir. İnsan imzaları, özgün ölçümün gerçeğe uygunluğu ve bağımsızlık ayrıca incelenir.

## İnsanlara devir

| Sorumlu | Kapanış kaydı |
| --- | --- |
| Bağımsız güvenlik uzmanı | Yetkili kapsam, kuruluş ve rol ayrımı, yerel denetleyici, anahtar ve lisans kontrolleri, bulgu listesi ve yüksek risklerin yeniden doğrulaması |
| Gizlilik ve hukuk | Pazar, işleme amacı, kaynak, alıcı, saklama, aktarım, hak talepleri, silme ve yedekten dönüş sonrası imha. Paket hakları ve nihai NOTICE |
| Kurulum ve operasyon | İmzalı tam kurulum, kaldırma kalıntıları, gerçek sürüm geçişi, bağımsız anahtar sorumlusu, ayrı hedefte ölçülmüş tam dönüş |
| Destek ve eğitim | Asıl ve yedek görevli, kapsam saatleri, güncelleme ve bakım sonu, P1/P3 insan yanıtı, TR/EN değerlendirme ve tekrar |
| Ürün sahibi ve müşteri | Yazılı sınırlı kapsam, 7–14 günlük izinli deneme, bağımsız kullanıcı kabulü, geri bildirim ve tekrar, imha tutanağı, imzalı sonuç |

### TR ve EN operatör tatbikatı

Yalnız iki sentetik kuruluş ve bir veya iki sanal kaynak kullanılır. Model, dış webhook, bildirim ve canlı müdahale kapalı tutulur.

| TR görevi | EN task | Ölçüt |
| --- | --- | --- |
| Gecikmiş sinyali güncel kayıttan ayır. | Distinguish delayed and recent contact. | Zaman damgası ve durumu iki dilde doğru açıkla. |
| Olayı kanıta bağla, simülasyon durumunu belirt. | Trace the finding and identify the reported simulation outcome. | İşlem gerçekleşmiş gibi anlatma. Kaydı olmayan sonucu beklemede tut. |
| P1 kesintisi ve P3 görüntüleme sorunu için devir yap. | Hand off a P1 interruption and a P3 display issue. | Arındırma, sınıflandırma, yedek kişi ve alıcı teyidi 4/4. |
| Geri dönüşü, sonraki yazıyı ve silme kaydını kontrol et. | Verify restored records, later writes and deletion evidence. | Her farkı açıkla veya durdur. |

P1 için ilk insan yanıt hedefi 1 saat, P3 için 24 saat önerilir. Bunlar [eski tatbikat](../C4_OPERATIONS_TR.md) hedefleridir. Resmî SLA ayrıca imzalanır. Zamanları UTC olarak kaydedin. Başarısız görevde eğitimi tekrarlayın. Kullanıcı kabulü ve üretim yetkisi ayrı kararlardır.
