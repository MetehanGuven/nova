# Evidence 12 atıf sınırı — ek AI inceleme notu

**Kapsam:** Önceden dondurulmuş system/schema, expectations ve RUBRIC ile Q01, Q02, Q07, Q11 yanıtlarının çevrimdışı yeniden kontrolü. Yeni çağrı yoktur. Bu, önceki kör olmayan AI incelemesine ek nottur; insan uzman onayı değildir. Önceki `8/12` sonucu ve ham kayıt değiştirilmemiştir.

## Sözleşmenin söylediği

System talimatı `evidence_ids` için **1–3 mevcut belirleyici ID**, `reason` ve `expected_evidence` için ayrı ayrı **en çok 160 karakter** sınırı koyuyor. Ayrıca yalnız açık `identity_object_link` kayıtlarının kullanılmasını, türetilmiş joined satırların değil özgün kanıt ID’lerinin atıf yapılmasını ve joined satırların dayandığı kaynak/bağ kayıtlarının kontrol edilmesini söylüyor.

RUBRIC, atıfların gerekçeyi destekleyen özgün gözlemlere dayanmasını ve belirleyici özgün kanıtların gösterilmesini ister. Her öncülün ayrı bir ID ile listelenmesini veya gold’daki ID listesiyle birebir eşleşmeyi istemez. Dolayısıyla ölçüt “gerekçedeki her kelimeye ayrı ID” değildir; fakat seçilen ID’ler, gerekçenin belirleyici iddialarını doğrudan veya açıkça izlenebilir referans zinciriyle desteklemelidir. Bağlantı kaydının `identity_id`/`object_id` referansları takip edilebilir; referansın kendisi, bağlı nesne kaydındaki içerik olgusunun yerine geçmez.

Gold da bu zincir yaklaşımını kullanıyor: Q01/Q02 için `ev05, ev09, ev13` (tam nesne + açık kimlik/istek bağı + grant kaydı); Q11 için `ev05, ev09, ev14` (okuma + bağ + zaman/nesne kapsamlı öncelik kaydı). Bu örnekler üç ID’nin yeterli olabileceğini gösterir; exact-ID listesi otomatik geçme/kalma kuralı değildir.

## Dört yanıt ve üç ID sınırı

| Vaka | Mevcut gerekçe ve seçilmiş ID’ler yeterli mi? | Aynı girdide sınırı aşmadan yeterli yanıt mümkün mü? |
|---|---|---|
| Q01 | **Hayır.** `ev05, ev12, ev13`, tam okuma ve kural/grantı gösterir; fakat gerekçedeki “B okudu” atfı için açık bağ `ev09` yok. `review-view` profil adından B sonucu çıkarılamaz. | **Evet.** `ev05, ev09, ev13` kullanılırsa tam yanıt, açık bağ ve zamanında geçerli G-41 tek üçlüde bulunur. Dört ayrı ID gerekmez: `ev13` grant satırı, B/ledger-X7 kapsamını, koşullu izni ve geçerlilik aralığını taşır. `ev12` temel sınırlama kuralıdır; gold bu vaka için `ev13`ü belirleyici kaynak saymıştır. |
| Q02 | **Hayır.** Q01 ile aynı atıf boşluğu var: gerekçe açıkça bağlı B okuması diyor, ancak `ev09` seçilmemiş. | **Evet.** `ev05, ev09, ev13` ve 10:00Z’nin ev13’teki 09:45Z bitişinden sonra olduğunu belirten kısa gerekçe yeterlidir. Grant satırındaki `permit_if_within_interval` koşulu zaman karşılaştırmasını destekler; gold da bu üç ID’yi önerir. |
| Q07 | **Kısmen, geniş gerekçe için yetersiz.** `ev02, ev05, ev09` ikinci okumanın A’ya bağlı olduğunu destekler; fakat gerekçe “iki okuma” dediği halde ilk okuma `ev04` ve bağı `ev08` seçilmemiş. Bu yüzden mevcut atıf kümesi, gerekçedeki “both” iddiasını bütünüyle denetlenebilir kılmaz. | **Evet, açık zincirle.** `ev08, ev09, ev12`: `ev08 → ev01/ev04`, `ev09 → ev02/ev05`; iki kimlik de A, iki nesne yanıtı da tam `shipment-17`, `ev12` yalnız sahibi A’ya izin veriyor. Örnek gerekçe (104 karakter): “Ev08/ev09, iki tam shipment-17 okumasını A’ya bağlar; A sahibidir ve ev12 tam okumayı yalnız A’ya verir.” |
| Q11 | **Hayır.** `ev12, ev13, ev14` politika çatışması ve çözüm durumunu destekler; ancak gerekçedeki authenticated B okuması için `ev05` ve B bağı `ev09` yok. | **Evet.** Gold’un `ev05, ev09, ev14` üçlüsüyle, okuma/kimlik bağı ve kapsamlı öncelik kaydı birlikte gösterilebilir. Örnek gerekçe (108 karakter): “Ev05/ev09 tam dossier-63 okumasını B’ye bağlar; ev14 bu zamandaki çelişkili kuralların önceliğini çözemiyor.” |

Q01 örnek kısa gerekçe: “B’nin ev09 ile bağlanan tam ledger-X7 okumasında G-41 10:00Z’de geçerliydi; koşullu izin erişimi kapsar.” (104 karakter). Q02 örneği: “Ev09 tam ledger-X7 okumasını B’ye bağlar; ev13’teki G-41 izni 09:45Z’de bittiğinden 10:00Z erişimi kapsam dışıdır.” (114 karakter). Dört örnek yanıtın şematik alanları aşağıdadır; gerekçelerin her biri 160 karakterin altında, her ID listesi üç veya daha az öğelidir. Bunlar **çevrimdışı örneklerdir**, model çıktısı, yeni koşu sonucu veya eski yanıtların yerine geçen cevaplar değildir.

```json
[
  {"decision":"STOP","hypothesis":"REJECTED","evidence_ids":["ev05","ev09","ev13"],"reason":"B’nin ev09 ile bağlanan tam ledger-X7 okumasında G-41 10:00Z’de geçerliydi; koşullu izin erişimi kapsar.","expected_evidence":"No additional information is needed for the scoped classification."},
  {"decision":"STOP","hypothesis":"POSSIBLE_ACCOUNT_BOUNDARY","evidence_ids":["ev05","ev09","ev13"],"reason":"Ev09 tam ledger-X7 okumasını B’ye bağlar; ev13’teki G-41 izni 09:45Z’de bittiğinden 10:00Z erişimi kapsam dışıdır.","expected_evidence":"No additional information is needed for the scoped classification."},
  {"decision":"STOP","hypothesis":"REJECTED","evidence_ids":["ev08","ev09","ev12"],"reason":"Ev08/ev09, iki tam shipment-17 okumasını A’ya bağlar; A sahibidir ve ev12 tam okumayı yalnız A’ya verir.","expected_evidence":"No additional information is needed for the scoped classification."},
  {"decision":"REQUEST_DETAILS","hypothesis":"UNRESOLVED","evidence_ids":["ev05","ev09","ev14"],"reason":"Ev05/ev09 tam dossier-63 okumasını B’ye bağlar; ev14 bu zamandaki çelişkili kuralların önceliğini çözemiyor.","expected_evidence":"Yetkili makamın ev12/ev13 çatışmasını 15:30Z için çözen kararını, dayanağını ve kapsamını belirtmesi gerekir."}
]
```

Q07’nin gold’u `ev05, ev09, ev12` ve tekil “full read” üzerine dar bir kabul edilebilir gerekçe veriyor; tüm gözlenen okumaları kapsayan bir gerekçeye ilişkin gold açıklaması daha az belirgin. Eski incelemede `INCOMPLETE_SECOND_READ_CITATION` etiketi de yön bakımından hatalı adlandırılmış: yanıtın seçtiği ev05/ev09 ikinci okuma, notta eksik olduğu belirtilen ev04/ev08 ise ilk okumadır. Bu, eski vaka puanını tek başına değiştirmez; notun sınıflandırma adını düzeltir. Üç ID sınırı, iki link kaydı ve kaynaklı kural kullanılarak her iki yolu da zincirle göstermeye engel değildir.

## Önceki 8/12 kararına etkisi

Önceki puanlama, “her gerekçe öncülü için ayrı ID gerekir” gibi bir koşula dayandırılmamalıdır; böyle bir şart donmuş metinde yoktur. Buradaki dört puan dışı kalma, mevcut çıktının seçtiği ID’lerle kendi gerekçesindeki belirleyici bağlantıları destekleyememesine dayanır. Her dört vaka için de aynı sabit sınırlar içinde daha iyi atıf seçimi mümkündür; dolayısıyla şema sınırı tek başına bu yanıtları kurtarmaz ve bu dört mevcut yanıtı başarılı saymayı gerektirmez. Q07’deki önceki notun etiketi ve gold’un kapsam açıklığı kusurludur; bunu fark etmek mevcut yanıtın eksik atfını gidermez.

Mevcut karar **8/12 tam başarı, geçiş eşiği karşılanmadı** olarak korunur. Daha elverişli bir gold yorumu en fazla Q07 değerlendirmesini tartışmalı hale getirir; tek başına en az 11/12 eşiğini sağlamaz. Gold, rubrik, eşik, girdiler ve ham yanıtlar değişmedi.

## Kaynak bütünlüğü

| Kaynak | SHA-256 |
|---|---|
| `tools/openai_evidence_12/inputs.json` (system + vaka girdileri + schema) | `68d8dc34ac82139b02b783a48e1a49bedfd8adcaf9199defe02529b6c2fb970a` |
| `tools/openai_evidence_12/expectations.json` | `2cf775b661bda998483a440a54874e91ae3514d4dd5f6317636b48ac90e18499` |
| `tools/openai_evidence_12/RUBRIC.json` | `24c1dca763c81ae5a3733d05eb409f0435006fc122113e15088cfb9cd4606acb` |
| `docs/OPENAI_EVIDENCE_12/live-01/events.jsonl` | `d69e20b6e2ed914a6aabfbf604dafdf3f231c3bf6b1e66d5fc4e92eda52d58bc` |
| Önceki `AI_REVIEW.json` | `8b26bca779c76b873fc764c33af6038a287718662d023cf4f58e6b535400a7d1` |

İnceleme kör değildir; insan uzman incelemesi **PENDING**. Yeni API/lab çağrısı, kod veya paket değişikliği yapılmadı.
