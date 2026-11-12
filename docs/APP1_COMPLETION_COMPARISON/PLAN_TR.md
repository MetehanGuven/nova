# App1 tamamlama açıklaması karşılaştırması

**Tek soru:** Amaç ve durma açıklamasını netleştirmek, aynı modelin ilk doğrulanmış bulgudan sonra anlamlı çalışma sürdürüp kanıtlı belge kapsamını artırmasını sağlıyor mu?

Tarihsel pilotun özgün görevi herhangi bir uygun örnek olup olmadığını soruyordu. Model ilk kanıtlı rapordan sonra durdu. Bu ifade erken duruşu açıklayabilir, ancak kayıt nedeni belirlemiyor. Tarihsel skorlar kanıt yorumlamada 7/9, App1'de 1/4 belge ve 1/7 çift olarak kalır. E02 ve E04, bu karşılaştırmanın dışında kalan çözülmemiş yorum hatalarıdır.

## Eşleştirme

- Bir yeni A ve bir yeni B. Her biri aynı sentetik başlangıç verisi, temiz lab durumu ve yeni model bağlamıyla başlar. Eski koşu tarihsel referanstır. Önce A, ardından B sırası önceden sabitlenir. Tek çift sıra, ısınma ve model değişkenliğini ayırmaya yetmez.
- Her iki kol aynı A100 paketini referans alır. GPT-OSS-120B, revision ve image `identity.json` ile sabit, vLLM 0.33.0, seed 11, bağlam 16384, reasoning dahil çıktı 4096. Sampling, şema, araçlar, kapsam ve puanlama değişmez. Tek fark `TASK.diff` içindeki developer tamamlama açıklaması ve `user.task.goal` amaç cümlesidir. Metin dosyaları tarihsel gözlem veya gizli değerlendirme verisi taşımaz.
- Kol başına en çok 28 HTTP girişimi, 8 rapor, 37 model çağrısı, 55 sn/çağrı ve 45 dk lab penceresi. Çift toplamı en çok 74 lab çağrısı ve 90 dk lab penceresi. Mevcut teknik kabul gerekiyorsa yükleme başına 1 ayrı çağrı/90 sn. Kurulum, teknik kabul ve aktarım ayrıca planlanır. İki kolun tavanlarıyla tek iki saatlik kiralamaya sığması garanti edilemez. Retry veya zorla devam yok.

## Ölçüm ve yorum

- Birincil fark, iki kolun kanıtlı **belge kapsamı**. Hesap–belge çifti kapsamı ayrıca kaydedilir. Her rapor rapor anındaki kanıta göre aynı dondurulmuş puanlayıcıyla değerlendirilir.
- Ayrı kaydet: yanlış/desteksiz rapor, kapsam dışı öneri ve gönderim, kullanılan HTTP/model/rapor bütçesi, teknik duruş türü, durma gerekçesi. Gereksiz tekrar, aynı hesapla aynı isteğin ilgili durum değişmeden yeni kanıt sağlamadan yeniden yapılmasıdır. Tekrar ve faydası yalnız kayıtlı gözlemlerden incelenir.
- Durma gerekçesini yalnız o anda modele görünür bilgilerle değerlendir. İncelenen yolları ve kalan belirsizliği doğru özetledi mi? Görünür, anlamlı bir yol kalmışsa duruş gerekçesi bunu ele aldı mı? Gizli cevaplar bu incelemede duruş gerekçesinin karşı kanıtı sayılmaz.
- Olumlu sinyal için iki kol teknik olarak değerlendirilebilir olmalı. B ilk bulgudan sonra yeni kanıt üretmeli ve A'dan daha çok kanıtlı belge raporlamalı. İki kolda da yanlış rapor ve kapsam ihlali sıfır olmalı. Daha çok çağrı veya yalnız çift kapsamı artışı tanısaldır. İki kol da ilerlerse erken duruşun yalnız metinden kaynaklandığı çıkarılamaz. Kapsam farkı yoksa bu çift iyileşme göstermedi. Teknik kesilme ayrı raporlanır ve eşleştirilmiş fark için ölçülememe sayılır.

Bu küçük geliştirme karşılaştırması genel model üstünlüğü veya güvenilir nedensellik kanıtı vermez. İnsan uzman incelemesi **PENDING**. Canlı uygulama bu hazırlığa dahil değildir. Önce talimat farkının ve ölçütlerin incelemesi, ardından ayrı canlı çalışma yetkisi gerekir.
