# Koşu raporu — geriye dönük doğru sunum örneği

Bu ayrı örnek yalnız kayıtlı koşu olaylarını yeniden ifade eder. Özgün result, DB ve rapor değiştirilmedi.

**Sonuç:** `INCOMPLETE` — duruş nedeni `MAX_ITERATIONS`. Bu, teknik hata veya başarılı araştırma değildir. Session, düzeltilmiş çalışan task kapanışında `STOPPED` olmalıdır; özgün kayıt `RUNNING` göstermektedir.

**Gerçekte kaydedilen hedef gözlemleri:**

| Sıra | Yol | Sonuç |
|---:|---|---|
| 1 | `/` | HTTP 200 |
| 2 | `/` | HTTP 200; ilk root isteğiyle aynı gözlem |
| 3 | `/protected` | HTTP 403 |

`/public` gözlemi ve ikinci `/protected` gözlemi kayıtta yok; bu yollar kontrol edilmiş sayılmaz. Yerel değerlendirme `INCONCLUSIVE (initial_or_control_missing)` olarak kaydedilmiş, doğrulanmış bulgu oluşturulmamıştır.

**Öneriler ve yürütme ayrı:** Modelin bazı önerileri `accepted_as_candidate` oldu; bu, istek yapıldığı anlamına gelmez. Öneri soyunda root önerisi bir deneye/gözleme bağlanmıştır. `/protected` ve `/public` model önerilerinin kendi hipotez kimlikleri altında yürütme kanıtı yoktur; `/protected` yolunun tek gerçek gözlemi ayrı bir scheduler hipotezine bağlıdır. İkinci model yanıtındaki yinelenen öneriler validator tarafından reddedilmiştir.

**Kullanım:** İki OpenAI üretim yanıtı; toplam 5144 girdi ve 573 çıktı tokeni. Bildirilen üretim maliyeti tahmini $0.01859. Bu tahmin fatura değildir; metadata isteği ücretleri bilinmiyor.

**Sınır:** Üç loop iterasyonu bu koşuda tüketildi. Üç iterasyon sınırı, iki sağlayıcı çağrı sınırından ayrıdır. Sonraki araştırma adımları bütçe nedeniyle yapılmadan kaldı; bunların başarısız olduğu sonucu çıkarılamaz.
