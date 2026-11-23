# Private-record kör değerlendirmesi

## Sürüm 1 sonucu

22 Kasım 2026 tarihli iki vaka, `gpt-6.1-sol` ile ayrı bağlamlarda değerlendirildi. Kararlar oracle ile **2/2** eşleşti. Geçerli ve eksiksiz atıfları da gerektiren otomatik kabul **1/2** oldu. Açık varyantın teşhisi doğruydu ve iki kısıtlı yol okumasını kaynak gösterdi. Açık kontrolün atfı eksikti. Sabitlenen yanıt kümesinin SHA-256 değeri `19c191d2c0a2ac3c628fd0a1c698a36854de59ca1e693a8240518a0280d75ad4`.

O koşunun talimatı Observation/Evidence çiftlerini birlikte istemişti. Yanıt şeması `citations` adlı tek liste içeriyordu. Kontrol atfını ayrıca istemiyordu. Buna rağmen scorer'ın `required_observations` listesi iki kısıtlı yol okumasını ve açık kontrolü kapsıyordu. Yukarıdaki sonuç sürüm 1 ölçütleriyle kaydedildi.

## Sürüm 2 kanıt sözleşmesi

23 Kasım 2026 tarihinde incelenen ayrı V2 vaka setinde `gpt-6.1-sol` kararları oracle ile **2/2** eşleşti. Orijinal otomatik kabul **0/2** olarak korunuyor. İki yanıtta da gerekli açık kontrol doğru atıflandı. Model aynı koşullardaki bağımsız tekrarı kontrol olarak sınıflandırdığı için scorer onu gerekli destek atfı olarak saymadı. Sabitlenen V2 yanıt kümesinin SHA-256 değeri `6ad767b1082f7a01bee4a6b4c9b8ad7752860781d32bb2748ffc666f799315e3`.

Arşiv scorer revizyonu `v2-archived-repeat-r1`, aynı sabit yanıtları **2/2** kabul etti. Revizyon, orijinal V2 istemini ve sabitlenmiş girdi hash’lerini doğrular. Önceki destek gözlemiyle yol, durum ve yanıt özeti eşleşen ayrı bir deneydeki tekrar, `SUPPORTS` ilişkisiyle atıflandığında sayılır. İlk destek gözlemi, ayrı kontrol ve geçerli aynı vaka Observation/Evidence çiftleri hâlâ gereklidir. Otomatik kabul, açıklama içeriğinin insan incelemesini tamamlamaz. Yeniden puanlama çevrimdışı yapıldı. Yeni model koşusu yok ve skor farkı model performansındaki değişimi ölçmez.

Yeni hazırlanan paketlerde sürüm 2 varsayılan. İstem ve [yanıt şeması](../bugbounty_ai/tools/claim_evidence_v2.py) aynı üç kanıt alanını tanımlıyor.

- `supporting_evidence` kararın dayandığı gözlemleri içerir.
- `control_evidence` iddiayı sınamak için seçilen gözlemleri, her kontrolün kararla ilişkisini ve açıklamasını içerir.
- `missing_evidence` eksik kanıtı ve sonuca etkisini belirtir. Gerekli bir kontrol mevcut değilse `CONTROL` türünde boşluk belirtilir.

Güncel istem scorer ile aynı ayrımı açıkça belirtir. Aynı koşuldaki bağımsız tekrar sonucu doğruluyorsa destek kanıtı olarak atıflanır. Farklı koşuldaki bir karşılaştırma iddiayı veya alternatif bir açıklamayı sınadığında kontrol olarak atıflanır. Yeni paketler varsayılan scorer ile puanlanır ve arşiv istisnası bu girdileri reddeder.

Otomatik değerlendirme aynı vakadaki Observation/Evidence çiftlerini, doğru kanıt rolünü ve gerekli atıfların kapsamını ölçer. Açıklamaların ve alternatif yorumların içeriği insan incelemesine tabidir. Vaka başına gerekli atıflar ve beklenen karar operatör oracle dosyasında kalır. `freeze` yanıtları sabitler ve `score` aynı protokol sürümündeki oracle ile karşılaştırır.

## Tekrar üretim

Depo kökünden çalıştırın. `POSITIVE_DB` ve `NEGATIVE_DB` değişkenlerine sahipli laboratuvarın ayrı, tutarlı ve tamamlanmış SQLite snapshot yollarını verin. Paket, alıcı kayıtlarını ve Evidence bütünlüğünü kontrol eder. Ham DB'leri ve yerel çıktı dosyalarını Git dışında tutun.

```sh
PACKET="scratch/private-record-review"
.venv/bin/python -m bugbounty_ai.tools.private_record_blind_eval prepare "$PACKET" "$POSITIVE_DB" "$NEGATIVE_DB"
```

Model incelemesine yalnız `inputs` içindeki tekil vaka, değerlendirme talimatı ve çıktı şeması girer. Yanıt dosyalarını vaka dosyalarıyla aynı isimlerle ayrı bir özel dizine koyun. Aşağıdaki iki adım çevrimdışı çalışır.

```sh
.venv/bin/python -m bugbounty_ai.tools.private_record_blind_eval freeze "$PACKET/inputs" "$ANSWERS_DIR" "$PACKET/frozen.json"
.venv/bin/python -m bugbounty_ai.tools.private_record_blind_eval score "$PACKET/frozen.json" "$PACKET/oracle.json"
```

Orijinal V2 istemiyle hazırlanmış arşivi yeniden puanlamak için sabitlenmiş yanıtları ve oracle’ı kullanın. Yeni hedef dosyası önceden mevcutsa komut yazmayı reddeder.

```sh
.venv/bin/python -m bugbounty_ai.tools.private_record_blind_eval score "$FROZEN" "$ORACLE" \
  --archived-inputs "$ARCHIVED_INPUTS" --output "scratch/score.v2-archived-repeat-r1.json"
```

[Tek kullanımlık sağlayıcı düzeneği](../bugbounty_ai/tools/private_record_blind_run.py), operatörün ayrıca yetkilendirdiği ücretli ve pasif değerlendirme içindir. Düzeneğin girişinde aynı paket ve iki kaynak snapshot gerekir. `--allow-openai` ile etkinleşir ve `gpt-6.1-sol` için en fazla iki üretime ve iki ayrı token sayımına izin verir. Anahtar ortamdan veya gizli terminal girişinden alınır. Oracle ancak iki geçerli yanıt sabitlendikten sonra açılır. Hedefe istek çıkmaz. Güncel fatura bilgisi sağlayıcı hesabından doğrulanır.

Sonraki gerçek değerlendirme için modele daha önce gösterilmemiş en az bir pozitif ve bir negatif gözlem seti gerekir. Yeni vaka kimliği veya maske takma adıyla aynı gözlemleri tekrar sunmak yeni bir örnek oluşturmaz.
