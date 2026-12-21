# Commercial 1.0 yerel destek tatbikatı

L1 etkiyi, sürümü ve arındırılmış olay zamanını kaydeder. P1 kritik kesinti veya aktif olay, P2 yüksek etki, P3 sınırlı bozulma, P4 bilgi talebidir. L2 operasyon ekibi P1 ve P2'yi hemen, diğerlerini L1 çözemediğinde devralır. L3 ürün ekibi kod hatalarını ve düzeltme doğrulamasını üstlenir. Güvenlik bildirimleri her sürümde özel kanaldan güvenlik liderine gider.

| Öncelik | İlk insan yanıtı | Müdahale hedefi | Güncelleme aralığı |
|---|---|---|---|
| P1 | 1 saat | 24 saat | 4 saat |
| P2 | 4 saat | 72 saat | 12 saat |
| P3 | 24 saat | 30 gün | 7 gün |
| P4 | 48 saat | 90 gün | 14 gün |

Süreler kesintisiz işler. Hedefler yerel tatbikat içindir. P1'de yönetici hemen çağrılır. Yanıt süresinin yarısında yanıt yoksa yedek, tamamında yönetici devreye girer. Müdahale hedefinde açık kalan kayıt yöneticiye gider. UTC 00–08 A, 08–16 B, 16–24 C ekibidir. Sonraki ekip yedektir. Devirde açık kayıt, son işlem, kalan süre ve sonraki bildirim alıcı tarafından doğrulanır.

İlk nöbet öncesinde ve üç ayda bir eğitim lideri sentetik P1 ve P3 açar. Katılımcı özel veri ayıklama, sınıflandırma, yedek çağrısı ve vardiya devrini gösterir. Dört adımı da geçenler için tarih ve değerlendirici kaydedilir. Eksikler tekrar eğitim gerektirir.

1.0 genel kullanıma açıldığı andan itibaren ilk 365 gün tam destek, sonraki 180 gün yalnız güvenlik bakımı uygulanır. 455. günde geçiş hatırlatılır. 545. günde bakım biter. L1 eski sürüm taleplerini yükseltmeye yönlendirir. Simülasyon bu taleplerde de iç triyaj sürelerini gösterir.

## Dağıtım ve denetim

Depo kökünde `python -B scripts/c4_operations.py` yerel envanterden `scripts/c4_compliance.json` üretir. Hukuk ekibi ürün sahipliği, katkı hakları, ticari yeniden dağıtım, kaynak sunma ve atıf yükümlülüklerini paket bazında doğrulamalı. Eksik metinler ve nihai dağıtım kapsamı kapanmadan bildirim taslağı yayımlanamaz. ISO 27001:2022 listesi ön değerlendirmedir. Yönetim rol sahiplerini isimle teyit etmeli ve her satıra kanıt, tarih ve bağımsız inceleme sonucu bağlamalı.
