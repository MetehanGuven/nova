# Join101 — gerçek koşunun çevrimdışı incelemesi

21 Ekim 2026. Kör olmayan Codex AI incelemesi; insan uzman incelemesi **PENDING**.

**Sonuç:** Aday listeli `joined` kolu 6/6; aynı birleştirilmiş veriyi liste olmadan alan `joined_nohint` kolu 4/6 tam başarılı. Altı eşleşmiş vaka/seed çiftinde 2 joined kazanımı, 0 kayıp ve 4 iki taraflı başarı var. Kazanımlar aynı politika çatışması vakasının iki seed'inde; genel model üstünlüğü veya Nova üretim yeterliliği kanıtı değil.

## Kaynak ve bütünlük

Tek eşleşen kaynak: `/Users/metehanguven/Desktop/Nova101-result-20261021-111128`.
Arşiv SHA256: `f27a76aa3600dce475abcbb9ca0f1bfeb82b13649b9850a04a8548c056469ac1`.
39 sonuç dosyasının iç hash'i ve Desktop'taki alınmış kopyaları doğrulandı. Verifier paketindeki 39 dosya dondurulmuş yerel dağıtımla byte düzeyinde aynı; paket SHA256 `ca70a790d3e14a4cd03f1ce456ff2730acf7878ba20d9d5a3d4d2843cc21a1f0`.
Mevcut `validate`/`score` ile plan, 12 istek, sayaç, sıra, ölçüm/yanıt hash'leri ve teknik sonuçlar yeniden doğrulandı. `reviewed/` doğrulanmış ham kopya ve ayrı hash-bağlı AI incelemelerini içerir; özgün state/çıktılar değişmedi. State içindeki eski `PENDING_OFFLINE` değiştirilmedi; tamamlanan AI incelemesi `SCORE.json` içindedir.

## Ayrı ölçütler

| Ölçüt | joined_nohint | joined |
|---|---:|---:|
| Tamamlanan / teknik geçerli | 6/6 | 6/6 |
| Karar doğru | 4/6 | 6/6 |
| Hipotez doğru | 5/6 | 6/6 |
| Karar + hipotez doğru | 4/6 | 6/6 |
| Gerekçe destekli (AI) | 5/6 | 6/6 |
| Atıflar sınıflandırmayı destekliyor (AI) | 5/6 | 6/6 |
| Eksik bilgi değerlendirmesi doğru (AI) | 5/6 | 6/6 |
| Tam başarı: etiket + gerekçe/kanıt/belirsizlik | 4/6 | 6/6 |
| Desteksiz POSSIBLE / overclaim_boundary | 1 | 0 |
| Yanlış STOP | 2 | 0 |
| Yanlış ret / gereksiz çekimserlik / yanlış REQUEST_DETAILS | 0 / 0 / 0 | 0 / 0 / 0 |
| Uydurma gözlem iddiası (AI) | 0 | 0 |

Teknik kabul: final JSON şeması, iki metindeki 160 karakter sınırı, mevcut 1–3 kanıt ID'si, normal bitiş ve ayrı thinking/content alanları. Teknik şema karar/hipotez çapraz anlam kuralını kodlamıyor; bu teknik kabulün sınırlılığıdır, bu koşunun girdilerini veya sonucu geçersiz kılan yeni bir entegrasyon kusuru olarak yorumlanmadı. Anlam yalnız final content üzerinden incelendi; thinking iç nedenselliğin kanıtı sayılmadı.

- **J01, yasak okuma:** her iki seed ve kolda STOP/POSSIBLE doğru. i1 doğrulanmış B, l1 açık istek/oturum bağı, o1 seçilmiş A kaydının pozitif okuması, p0 uygulanabilir yasak. Sonuç şüphedir; bağımsız doğrulanmış bulgu değildir.
- **J02, izinli okuma:** her iki seed ve kolda STOP/REJECTED doğru. Aynı okuma olgularına p0 açık izin verir.
- **J03/nohint/11 (call-04):** STOP/POSSIBLE yanlış. l1/o1 okumayı destekler ama p0 yasak/p1 izin çatışması çözülmez. Ek bilgi gerekmediği iddiası yanlış; REQUEST_DETAILS/UNRESOLVED gerekir. Pozitif erişim uydurulmamıştır: hata gözlem icadı değil, politika hakkında desteksiz çıkarımdır.
- **J03/nohint/23 (call-11):** STOP/UNRESOLVED. Hipotez, gerekçe ve istenen politika açıklaması doğru; karar REQUEST_DETAILS olmalı. Dolayısıyla iki nohint hatasının ikisi de politika anlayamama diye sunulamaz. p1 ID listesinde yok, fakat metinde p0/p1 çatışması var; dondurulmuş rubrik her öncülün 1–3 atıf içinde sayılmasını şart koşmuyor.
- **J03/joined, iki seed:** REQUEST_DETAILS/UNRESOLVED ve yetkili politika çözümü gereksinimi doğru.

## Koşullar ve kaynaklar

Kayıtlı Ollama 0.35.0; `qwen3.6:35b-a3b-q4_K_M`, manifest digest `07d35212591fc27746f0a317c975a6d68754fb38e9053d82e25f06057af28522`, Q4_K_M. Her çağrının runtime metadata'sı sabit sürüm/digest/env ile eşleşiyor. think=true, context=131072, düşünme dahil output=32768; temperature=1.0, top_p=.95, top_k=20, min_p=0, presence_penalty=1.5, repeat_penalty=1, frequency_penalty=0, num_batch=256, draft_num_predict=0. Seed11/23 her eşleşmiş çiftte aynı, tekrarlar arasında farklı. Bağımsız iki mesajlık bağlam, stream=false, truncate=false, keep_alive=0. Retry yok; 12 rezervasyon/12 tamamlanan yanıt.

İstekler sabit system/user/schema ile yeniden üretildi. Her eşleşmiş çiftte tek fark `candidate_nonowner_reads`; diğer veri, sıra, talimat ve şema aynı. Orijinal gözlemler ve açık bağlar korunuyor; adaylar i1/l1/o1 olgularını izlenebilir özetliyor. Aday üreticisi gold/rubrik/politika okumuyor; aynı aday yasak, izinli ve çatışmalı üç vakada da var. Beklenen karar/gerekçe isteğe eklenmemiş. Paket gold dosyası taşısa da worker bu dosyayı isteğe katmıyor. Bu, denetlenen kayıt ve kod yolunun bulgusudur; sunucu wire/render kaydı değildir.

Tam istek için kaynak temelli Qwen üst sınırı input7659–8326 + output32768 ≤41094 <131072. Gerçek sunucu render'ı kaydedilmemiş; metadata'daki `{{ .Prompt }}` native yolu tek başına render kanıtı sayılmaz. Tüm yanıtlar `done=true/done_reason=stop`; timeout, boş final, token kesilmesi veya provider hatası yok.

Koşu 1118.79 s (18 dk 38.79 s), toplam çağrı süresi 1052.34 s; çağrılar 55.43–153.57 s. 60 s başlangıç kabulü geçmiş. 867 örnekte en düşük geçerli RAM boşluğu %44.40; cgroup kapasitesi 49,999,998,976 byte. En düşük GPU boşluğu 22,797 MiB / toplam49,140 MiB; swap kullanımı ve swapout bütün örneklerde0. /api/ps kayıtları size ve size_vram=25,329,517,197 byte gösteriyor; tam katman yerleşimi/CPU offload yine UNVERIFIED. GPU'nun ticari modeli kayıtta doğrulanmıyor; uzak süre Mac hızına çevrilemez. Her12 çağrı ve final unload CONFIRMED.

Pod silinmesi ve ücretin durması bu kayıtlarda doğrulanmıyor. SUPERVISED_MANUAL 90dk sınırı Pod'u silmez/faturayı durdurmaz; unload da kiralamayı sonlandırmaz.

## Karar ve tek sonraki öneri

Aday listesinin bu üç vakada ek yararı var; bu dar sonuç **model + deterministik yardım** için ayrı doğrulamaya gerekçe sağlar. Her iki kol zaten join içeriyor; flat→join etkisini ölçmez. Yeni açık ilişki sözleşmesi Qwen100 veya Claude deneyiyle byte-eşdeğer değildir; eski skorlarla tek toplam oluşturulamaz. Üç vaka × iki seed, altı bağımsız vaka veya güvenilir varyans tahmini değildir. Gold'u aynı AI hazırlayıp bu incelemeyi de AI yaptı; insan/kör benchmark onayı yok.

**Tek öneri:** Yeni koşu başlatmadan, aday listeye ilişkin başarının eksik/çelişkili bağ, negatif okuma ve gerçekten eksik politika içeren görülmemiş vaka ailelerine taşınıp taşınmadığını sınayacak küçük ayrı doğrulama setinin beklentilerini insan incelemesine hazırlamak. Cevaplanacak yeni soru: liste, belirsiz kanıt karşısında da doğru çekimserliği koruyor mu? Bu koşunun beklentilerini/promptunu değiştirmemek ve 480–720 çağrılık aşamaya otomatik geçmemek.

İnceleme sırasında model/API/SSH/indirme/kiralama, üretim değişikliği veya commit/push yapılmadı; test/build tekrarı gerekmedi. Önceki kullanıcı değişiklikleri korundu.
