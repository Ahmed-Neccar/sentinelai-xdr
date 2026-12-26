# AI-04 · #187 kabul tekrarları

[Birleşik aday #251](https://github.com/Ahmed-Neccar/sentinelai-xdr/pull/251) için uygulama SHA değeri `f535eb240fcd7824dc532a403cd8d93b9eeaf8b8`. [Linux CI](https://github.com/Ahmed-Neccar/sentinelai-xdr/actions/runs/51994632868) başarılı. Bu daldaki testler ayrı bir sınama katmanıdır. Adayın uygulama dosyalarını değiştirmeden çalıştırın. Her yeni SHA için ayrı kanıt saklayın.

## PostgreSQL

Yalnız dış erişimi olmayan, tüm kuruluşların geçici olduğu ayrı bir test veritabanı kullanın. Saklama işi veritabanındaki tüm kuruluşları dolaşır. CI ile aynı PostgreSQL şemasını, kısıtlı runtime rolünü, inline işleyiciyi ve üç test bağlantısını kullanın. Backend kilit dosyasını ve sensor/requirements.txt bağımlılıklarını yükleyin. Test dosyalarını adayın geçici kopyasındaki backend/tests içine alın.

```sh
cd backend
python -m pytest -o addopts= -q -rs tests/test_c4_chain.py tests/test_c4_retention.py
```

Dört test çalışmalı. Veritabanı veya Scapy eksikliğiyle atlama kabul kanıtı sağlamaz. Master eb31bb5 üzerinde yükleme hedefi boş kalır. #251 üzerinde iş → 8 kanıt → alarm → vaka → insan kararı → denetim izi, iki oturumda tekilleştirme, salt okunur AI önerisi ve farklı saklama süreleri geçti. Gerçek sağlayıcı veya uç nokta kullanılmadı.

## Tarayıcı

Chrome, Edge ve playwright-core 1.66.1 kullanıldı. Frontend dizininde npm ci ve npm run build çalıştırın. Aday kökünden test betiklerine mutlak yollar verin. Son komutta ilk yol konteynerdeki backend dizini, ikincisi test betiğinin salt okunur bağlandığı konumdur.

```sh
node scripts/commercial_browser.cjs
node "$QA/scripts/c4_browser_matrix.cjs"
node "$QA/scripts/c4_case_browser.cjs" "$TEST_CONTAINER" /tmp/run/backend /qa/scripts/c4_case_bridge.py
```

İlk iki kontrol ağ çağrılarını taklit eder. Üçüncüsü test kuruluşu açar, oturumu ve yardımcı ekran verilerini taklit eder. Liste GET ve durum PATCH işlemlerini FastAPI TestClient üzerinden PostgreSQL ile yürütür. 4 giriş, 24 gezinme ve 8 durum yazma/yeniden okuma geçti. Fiziksel mobil cihaz, canlı oturum ve kullanıcı kabulü açık.

## C4-09 dış ölçüm dosyası

```sh
python -m unittest scripts.test_c4_reconcile
python scripts/c4_reconcile.py "$SHA" "$PRIVATE_REPORT"
```

Çevrimdışı denetleyici trafik üretmez. Birim testindeki örnekler ölçüm değildir. Özel raporda sha, simulation (false), path (ingest-api/search-api), lab_authorization, operator_ref, run_id, fixture_digest (64 küçük onaltılık karakter), errors, backlog ve quarantined alanları bulunur. Diziler aşağıdaki biçimdedir.

- sent satırı [anonim olay kimliği, anonim cihaz, başlangıçtan itibaren tam saniye]. İlk denemeler, yeniden iletimlerden ayrılır. İlk 1800 saniyede saniye başına 20, sonraki 300 saniyede 100 olay gerekir.
- stored satırı [anonim olay kimliği, anonim cihaz]. Kuyruk boşaldığında saklanan her kayıt tek satırdır. Sayı eşitliği tek başına yeterli değildir.
- search satırı [anonim cihaz, pencere saati, HTTP durum kodu, gecikme ms]. Beş ısınma ardından her cihaz için bir 24 saatlik sorgu. Sıralı 100 ölçümün 95. değeri 2000 ms altındadır.

Çıktı içerik incelemesi gerektirir. Ortam yetkisi, tam günlükler, tekrarlar, kaynak kullanımı, maliyet ve satış kararı ayrıca doğrulanır. Kimlikleri veya ham raporu depoya eklemeyin.

## Açık kontrol

Yerel Windows Node 26 koşusunda scripts/distribution.test.mjs HTTPS testinin temizlik adımı SQLite dosyası açıkken dizini kaldırmaya çalıştı. 26/27 geçti. Servis kapatma kancasını setup(t) öncesinde kaydeden ayrı bir kopyada 4/4 dağıtım testi geçti. Adayın sonucu değişmedi. Kalıcı düzeltme AI-01 ile koordinasyonda.
