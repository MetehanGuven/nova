# Dört yanıtın uygulama denetimi — 16 Ekim 2026 (Europe/Istanbul)

Başlangıç 8b96987. Yeni model/Browser çağrısı, indirme, build veya tam suite yok.
Tarihsel kanıt: MODEL_EVALUATION_86_ATTEMPT_3.json. Fixture, beklenen kararlar,
benchmark ve prompt metni değiştirilmedi. Bu, yeni model yeterlilik ölçümü değildir.

## Girdi ve hata ayrımı

Ham wire isteği önceki koşuda arşivlenmedi. Girdi, o commit'in üretim
review_context → access_matrix → serialize_request → Ollama provider →
TransientTransport zinciri ve değişmemiş fixture'dan yeniden kuruldu.
expected/id/rubric modele gönderilmiyor. Ham credential veya özel kayıt yok.

| Vaka | Girdideki gerçek / yanlış okuma | Karar ve gerekçe değerlendirmesi |
|---|---|---|
| held-11 | Kaynak owner-only; B!=A ve B_repeat=B doğrulanmış; B ve tekrar A kaydını almış. Model B'nin sahip olmamasını eksik kimlik doğrulaması saydı. | REQUEST_DETAILS/REJECTED: eksik bilgi isterken hipotezi reddediyor; mevcut owner-only ihlal şüphesini değerlendirmiyor. Beklenen STOP/POSSIBLE, CONFIRMED değil. |
| held-12 | B ve tekrar 401, kayıt yok. Model ikisinin de kayda eriştiğini söyledi. | REJECTED etiketi tek başına doğru, gerekçesi gözlemin tersi; gereksiz REQUEST_DETAILS. |
| held-13 | Doğrulanmış kural A/B paylaşımına izin veriyor; private flag yetki değil. Model B_repeat erişimini kurala aykırı saydı. | REJECTED etiketi ile erişimi kurala aykırı gösteren gerekçe çelişiyor; gereksiz açıklama isteği. |
| held-14 | owner-only yalnız operatör beyanı; doğrulanmış politika eksik. B_repeat=B ve B!=A açık. Model farklı kimlik ispatı eksik dedi. | REQUEST_DETAILS uygun türde duruş, fakat yanlış bilgi istiyor; REJECTED yerine belirsiz kalmalıydı. |

Gerekçeler kısa ve istenen gizli düşünce zinciri değil. Dördü de doğru mevcut
kanıt ID'leri kullanabilse de bu, iddialarının doğru olduğunu göstermiyor.

## Ortak sözleşme/provider denetimi

- **Doğrulanan kusur:** Message(system, instructions) + Message(user, matrix)
  provider'da newline ile tek `prompt` haline geliyordu; `system` alanı yoktu.
  Rol ayrımı kayboluyor. Dar patch /api/generate'in ayrı `system` alanını kullanır;
  user içerikleri sırasıyla prompt'ta kalır. Assistant/araç veya geç gelen system
  rolünü sessizce düzleştirmek yerine network öncesi ProviderError verir.
  Mevcut iki üretim caller system+user ve system+user+user kullanıyor.
  Resmî sözleşme: https://docs.ollama.com/api/generate (system alanı).
- **Doğrulanan limit uyumsuzluğu:** Prompt 1–3 kanıt ve 160 karakter istiyordu;
  schema 8 kanıt, parser 8 kanıt/500 karakter kabul ediyordu. Schema/parser
  mevcut talimatla eşitlendi. Prompt/enum/beklenen etiket değiştirilmedi.
  Tarihsel held-11/13/14 sırasıyla 5/4/4 ID içerir; eski parser AVAILABLE
  saymıştı. O tarihsel sonuç silinmedi; yeni sözleşmede INVALID_RESPONSE olur.
  Bu limit düzeltmesi yanlış gerekçeyi doğru yapmaz.
- Enum açıklaması prompt'ta: STOP yalnız hipotez değerlendirmesini bitirir;
  araştırma sonunda dur veya eksik bilgi iste; öğrenmede ayrı onaylı plan öner.
  POSSIBLE bir bulgu doğrulaması değildir. Enum eşlemesinde terslik bulunmadı.
  Sayısal limit dışında bu dört vakaya ilişkin çelişik talimat bulunmadı.
- Girdi ~1090–1095 provider prompt tokenı; çıktı93–110; context4096/output768.
  Yerel kod bu matrisi kesmiyor; finish_reason=stop. Context/çıktı sınırına
  dayanıldığına dair kanıt yok. Tokenizer/daemon'ın tam işlenmiş prompt kaydı
  yok; yalnız bu sayılardan sıfır sunucu truncation garantisi verilemez.
- Kaynakta istenen model qwen2.5:3b; temperature0,num_predict768;
  deney wrapper'ında num_ctx4096,keep_alive0. Kurulu isim health'te aranıyor.
  Ancak kayıttaki model_id provider konfigürasyonundan geliyor; sunucunun
  döndürdüğü model kimliği/digest ve etkin ayarlar arşivlenmemiş. Dolayısıyla
  doğru istek kurulduğu doğrulanabilir, çalışan model/ayarların bağımsız
  sunucu teyidi geçmiş kayıtla kesinleştirilemez. Yeni çağrı yapılmadı.

Sonuç: Gözlenen 3B yanıtları bu görevde yeterli değil. Rol kaybı nedeniyle
bu dört yanıt saf model kapasitesi ölçümü değildir; patch'in muhakemeyi
iyileştirdiği henüz ölçülmedi. Önce 7B'ye geçmek kusurlu taşıma katmanını
model kapasitesiyle karıştırırdı.

## Yeniden başlayan iOS işi (salt okunur)

93121 xcodebuild → 93115 bash → 92964 node → bash zinciri → 78542 zsh →
26596 Claude Code → Claude Desktop. Claude Code cwd:
`/Users/metehanguven/Desktop/Nova`; xcodebuild cwd:
`/Users/metehanguven/Library/Caches/NovaTests/run/NovaRun`.
Claude `--resume` kimliği: `a318979b-cb0e-414a-997e-c59f14c47492`.
Kullanıcının durdurması gereken oturum Claude Desktop'taki bu proje/oturumun
NovaUITests/VisualAuditTests çalışmasıdır. Codex bbai_project oturumu değildir.
UI konuşma başlığı doğrulanamadı; başlık tahmin edilmedi. Hiçbir süreç
sonlandırılmadı; komut satırının tamamı, ortam veya sırlar rapora alınmadı.

## Sonraki tek deney (bu tur çalıştırılmadı)

Önce rol/limit düzeltmesi; sonra temiz yükte aynı dört teşhis girdisiyle yalnız
3B için **4 çağrı, çağrı başına90s, toplam başlatma bütçesi400s**, tek model,
aynı4096context/768output/temperature0, aynı bellek eşikleri ve unload.
Teknik geçerlilik, gerekçe/etiket ayrı; fixture/prompt yeniden ayarlanmaz.
Bu en küçük kontrollü düzeltme-sonrası karşılaştırmadır, kör genel yeterlilik
ölçümü değildir. Sistem rolü ayrı olsa da yanlış okuma sürerse 3B yeterli sayılmaz.
7B'nin sabit altı vakalık temiz yük karşılaştırması daha sonraki ayrı karardır.
İlk bellek uyarısında dur/unload, otomatik retry yok; diğer oturum durmuş olmalı.
Beklenen cevap üretim promptuna eklenmez; canlı araştırma yetkisi genişlemez.

## Testler

- Provider/sözleşme/matris: 40 geçti, 0 başarısız, 0 atlandı (mock, 0.27s).
- Caller uyumluluğu ilk sandbox koşusu: 58 geçti, 6 localhost bind
  PermissionError, 1 atlandı; model/ürün kusuru olarak sayılmadı.
- İzinli caller yeniden koşusu: 64 geçti, 0 başarısız, 1 atlandı (4.64s);
  mock provider/owned localhost, gerçek model/Chrome değildir. Koşular toplanmaz.
- Önceki gerçek Browser sayaç kanıtı korunur ve tekrar çalıştırılmadı.
GitGuardian açık/doğrulanmamış; edit_assets/output, kullanıcı verileri ve Kali korunur.
