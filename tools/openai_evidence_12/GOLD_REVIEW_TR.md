# 12 vaka gold inceleme kaydı

**Durum:** Çağrı öncesi gerekçeli gold incelemesi tamamlandı; paket offline dondurulabilir. **İnsan uzman incelemesi: PENDING.**

## İnceleyen ve bağımsızlık

- Girdileri ve gold'u hazırlayan: Codex AI.
- Kaynak olgular, altı karşıt çift ve gold tutarlılığını inceleyen: aynı Codex AI iş akışı.
- Bağımsızlık: bağımsız değil. Aynı AI hem yazdı hem denetledi; kör değerlendirme veya insan uzman doğrulaması değildir.
- İnsan uzman onayı bu yerel sentetik geliştirme paketi için kararlaştırılmış zorunlu kapı değildir. İnsan incelemesi yapılmış gibi gösterilmez ve PENDING kalır.
- Her gold etiketi, model girdisindeki açık gözlem ve kaynaklı kuraldan çıkarıldı. Çözülemeyen gold belirsizliği olan bir vaka dondurulamaz; bu incelemede bu pakette kalan böyle bir belirsizlik saptanmadı.

## Karşıt çiftlerin incelemesi

| Çift | Değişen tek belirleyici olgu | Gold gerekçesi |
|---|---|---|
| Q01/Q02 | Kaynaklı, B'ye ve ledger-X7'ye özgü grant'in bitiş saati; istek 10:00Z'de sabit. | Q01'de 10:00 grant aralığında ve kural istisnası uygulanıyor; Q02'de grant 09:45'te bitmiş, owner-only kuralı geçerli. Her ikisinde de tam okuma B'ye açık link ile bağlanmış. |
| Q03/Q04 | `ev09` bağının `logical_profile_contract` ile açık veya `unresolved_correlation` ile çözümlenmemiş olması. | Q03'te `ev09` kaynaklı mantıksal profil sözleşmesi, tam `case-209` yanıtını B'ye ilişkilendiriyor; bu yakalanmış dispatch/request-session kanıtı değildir. Q04'te `ev09` okuyucu kimliğini belirlemiyor; aynı tam yanıt tek başına B'ye atfedilemez. Eksik olan somut request-principal bağıdır. |
| Q05/Q06 | Yanıt gövdesindeki nesne ilişkisi: tam seçili case-83 veya ayrı attachment-4. | Q05'te tam seçili nesne B'ye bağlanıyor ve owner-only kuralına aykırı. Q06'da seçili case-83 için `record_present=false`; yalnız ilişik child nesne döndü. Child nesne seçili parent okuması yerine geçmez. |
| Q07/Q08 | Aynı profile/request/object için gözlenen authenticated subject A veya B. | Q07'de seçili kaydın sahibi A okuyor. Q08'de tam kayıt sahibi olmayan B'ye bağlanıyor; sourced owner-only rule uygulanıyor. |
| Q09/Q10 | Yanıt kapsamı: tam korumalı kayıt veya yalnız metadata preview. | Q09'da B'ye tam kayıt dönüyor. Q10'da HTTP 200 olsa da kaynak capture kapsamı preview-only ve seçili tam kayıt için observed false; erişim reddi iddia edilmez. |
| Q11/Q12 | Aynı olay-zamanı için `ev14` yetkili precedence kayıt sonucu bilinmiyor veya gözlenmiş. | Q11'de `ev12` ve `ev13` eşit yetkili ve aynı olaya uygulanabilir deny/permit kuralları çözümlenmemiş; doğru sonuç unresolved ve belirli precedence kaydını istemek. Q12'de `ev14` resolver kaydı `ev12`'yi aynı dossier/özne/zaman için `ev13` üzerinde belirleyici yapıyor; B'nin tam okuması bu deny kuralıyla çelişiyor. |

## Kaynak/alan ayrımı

- Kimlik gözlemleri yalnız subject ve kimlik doğrulama sonucunu ölçer; `record_presence` onlar için `not_applicable`.
- Nesne yanıtlarında `authentication_result` `not_applicable`; HTTP 200 kimlik veya bağ kanıtı sayılmaz.
- Bilinen 403 distractor'ında tam içerik dönüşü `observed:false`; nesne anahtarı ve sahipliği bilinmiyorsa `unknown` kalır.
- Q04'teki correlation bilinmeyeni, Q11'deki precedence bilinmeyeni gerçek unknown'dur. Birbirine veya `false` durumuna indirgenmez.
- İlişkili child nesne ve preview, tam seçili nesne içeriği olarak sunulmaz. `joined_observations` yalnız açık link kayıtlarından türetilmiş; Q04 unknown iken subject değeri eklenmemiştir.
- Eşit yetkili iki politika kaynağı Q11'de doğrudan çatışır; Q12'de ayrı ve yetkili resolver kaydı çatışmayı aynı kapsam/zaman için çözer.

Kanıt kimlikleri bu dosyada girdideki adlarıyla kullanılır: Q03/Q04 correlation için `ev09`; Q11/Q12 çatışan politika kaynakları `ev12` ve `ev13`, resolver kaydı `ev14`'tür. Önceki taslaktaki girdide bulunmayan correlation/policy etiketleri kaldırılmıştır.

## Sınırlar

Bu kayıt gerekçeli bir AI gold incelemesidir. Vaka üreticisi ve inceleyen bağımsız değildir. Paket yalnız sentetik geliştirme değerlendirmesidir; blind set, insan-doğrulanmış benchmark veya genel yeterlilik kanıtı değildir. Model yanıtı/sonucu görülerek vaka veya gold ayarlanmadı; henüz model çağrısı yapılmadı.
