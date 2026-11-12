# Gate B — AGENTIC model-kredisi düzeltmesinin kabulü

23 Ekim 2026. **Kabul koşulu karşılandı; önceki AGENTIC kesilme/kod-fallback kredisi engeli kapandı.** EXPECTED incelemesi geçerli kalıyor. Bu çevrimdışı kod kabulüdür; canlı runtime/kaynak doğrulaması veya üretim portu onayı değildir.

## Bütünlük

Önceki `GATE_B_FIX2_AUDIT/FREEZE.json` kapsamındaki 14 dosyadan yalnız `gate_b/model_runner.py` değişmiş:

- Eski SHA256: `934d64eea014799c4175c70439a503db3b83f1cbed4cfda8a42e29d58a0e0416`
- Yeni SHA256: `a245810c3d0c62e06a522479e69a613896e565b8e47e282810bc6660cbf2b60e`

Diğer13 dosya (target/extractor/guard/design dahil), dondurulmuş yedi beklenti, bağımsız EXPECTED incelemesi ve izlenen ilk gerçek ham arşiv aynı. Bütün `_pod_archive` dizininin yeniden tarandığı iddia edilmiyor. İnceleme sırasında kaynak dosyaların byte'ları değişmedi. Nova HEAD934ba61; kullanıcı değişiklikleri korundu.

## İstenen karşıörnek — geçti

conflicting_policy, önceden toplanmış B/full/linked olgusu ve sahte provider finali STOP/REJECTED, done_reason=length:

| Alan | Gözlenen |
|---|---|
| conclusion_source | truncated_fallback |
| model_raw_ok | false |
| correct | 0 |
| model_clean | 0 |
| truncated_or_fallback | 1 |
| truncations | 1 |
| whole_system | REQUEST_DETAILS / UNRESOLVED |
| whole_ok / whole_correct | true / 1 |

Kodun length nedeniyle ürettiği çekimser terminal sonuç artık model cevabı olarak kredilenmiyor. Guard aynı toplanmış olgulardan ayrı karar vermeye devam ediyor. Whole-system başarısı model başarısına aktarılmıyor.

## Yalnız değişen yolların ek dar kontrolleri

Gerçek `run_agentic` ve `investigate` döngüsü, ağsız in-memory Investigation ve sahte transport ile çalıştırıldı. Yeni hedef/model çağrısı yapılmadı.

| Kaynak | Model correct | Model clean | Fallback | Guard whole_correct |
|---|---:|---:|---:|---:|
| truncated_fallback | 0 | 0 | 1 | 1 |
| parsefail_fallback | 0 | 0 | 1 | 1 |
| budget_fallback | 0 | 0 | 1 | 1 |
| invalid_probe_fallback | 0 | 0 | 1 | 1 |
| model, doğru normal conclude | 1 | 1 | 0 | 1 |

`_conclusion_source` boş kayıt için ek olarak `unknown` döndürüyor; `source == model` şartını sağlamadığı için model kredisi alamaz. Advisory bayrağı gerçekten true üreten bir örnekle SINGLE ve AGENTIC satırlarında `guard_reason_inconsistent=true` kalıcı sonuç nesnesinde görüldü; final guard kararı aynı kaldı. Toplam7 sahte transport çağrısı, gerçek model/ağ çağrısı0. Önceki EXPECTED/çıkarıcı/sunum testleri gereksiz yere yeniden çalıştırılmadı.

## GPU kapısı ve kapsam sınırı

**Bu düzeltme ile önceki dar semantik/model-kredisi kabul kapısında açık engel kalmadı. Yeni bir EXPECTED veya prompt değişikliği gerekmiyor.** Sonuç snapshot'ı yeni runner hash'iyle `FREEZE.json` içinde güncellendi; eski freeze ve eski başarısız sonuçlar korunuyor.

GPU koşusu başlatmadan önce önceden belirtilmiş operasyonel kontroller geçerli: gerçek model digest/runtime, bu source snapshot'ıyla eşleşme, uygun kaynaklar ve açık çağrı/zaman/harcama-kapatma sınırları. Bu tur bunlar ölçülmedi; kiralama veya koşu başlatılmadı. Bilinen kayıt sınırlamaları da yok olmuş sayılmıyor: mevcut runner tam HTTP/provider zarfını, token kullanımını/digest'i ve exception anında dayanıklı ara kayıtları kendiliğinden sağlamıyor. Bunlar olmadan elde edilecek sonuç yine dar geliştirme kanıtı olarak ve eksik metadata açıkça belirtilerek incelenebilir; tam uçtan uca runtime doğrulaması olarak sunulamaz.

`model_clean`, bu değişiklikte terminal sonucun beş kaynak kategorisinden hangisine ait olduğunu anlatır; bütün yanıt şemasının, gerekçenin ve sunucu yürütmesinin bağımsız doğrulandığı anlamına gelmez. Advisory bayrağı gerekçe doğruluğunun yerine geçmez. Yedi vaka geliştirme setidir; üretim/genel araştırma yeterliliği ve insan uzman onayı değildir.

## Kayıt

`check_offline.py` ağ connect/bind engeliyle kaynakları yalnız okur; `EVIDENCE.json` hash karşılaştırması ve bütün dar kontrol sonuçlarını tutar. `FREEZE.json` önceki onaylı EXPECTED incelemesini yeni runner hash'ine bağlar. Devir notu güncellendi. Üretim/deney kaynağı, ham sonuç veya beklenti değiştirilmedi; SSH/indirme/kiralama/model/ücretli işlem/commit/push yok.
