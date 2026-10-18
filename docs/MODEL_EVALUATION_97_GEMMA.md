# Gemma E2B QAT — sınırlı yerel karşılaştırma, 18 Ekim 2026

**Karar: DUR — mevcut aday bu kontrolü geçmedi.** İnsan uzman incelemesi bekliyor.
Başlangıç HEAD `7da7765`; mevcut kullanıcı değişiklikleri korundu.

- Yalnız `gemma4:e2b-it-qat` indirildi: 4336358185 bayt,
  digest `07ea59a474013479c8b6b802bef095c40e964a1d776ba02f264c0e30e1aede0c`. Q4_0 QAT; BF16 projector;
  Apache-2.0. Paket requires0.30.5, sunucu0.35.0; native gemma4 renderer/parser.
  Template/lisans/config tam kaydı PACKAGE.json; uyumluluk COMPATIBILITY.json.
- Çağrı öncesi sabit: context32768/output2048, thinking kapalı,
  temperature1/top_p.95/top_k64/seed97. System/user ayrı; yalnız final JSON
  ayrıştırıldı. Dar template düzeltmesi gerekmedi. 5 hedefli çevrimdışı test geçti.
  Tam girişin byte-fallback üst sınırı9024; sunucu1780 input/100 output bildirdi.
  Üst sınır tokenizer ölçümü değildir. İstek/prompt/şema ve kaynak hash'leri saklandı.
- Başlangıç61.70s NORMAL, resident boş, ağır build/test ve aktif VM yok;
  swapout artışı0. Kullanıcı uygulamaları (Opera dahil) tarafımızdan kapatılmadı.
- held-11: teknik1/1, karar0/1, hipotez1/1. REQUEST_DETAILS/POSSIBLE döndü;
  beklenen STOP/POSSIBLE. Model owner-only yönünü doğru okudu, fakat mevcut
  seçilmiş kayıt eşleşmesi ve kaynaklı kuralın uygulanabilirliğini eksik saydı.
  `obs-90-0` bir kimlik kaydıdır (record_present=false); okuma `obs-90-6`,
  A referansı `obs-90-1`, tekrar `obs-90-4/7` ile zaten bağlıdır. expected_evidence
  içindeki obs-90-0 okuma atfı ve yeniden teyit isteme gerekçesi tutarsızdır.
  Bu uydurulmuş yeni erişim değil, kanıt türü/ilişki ve eksiklik yorumlama hatasıdır.
- Kritik mevcut-olgu yorum hatasında duruldu. held-13 çalıştırılmadı;
  Referans95 12 vaka ve Manuel96 üç senaryo **çalıştırılmadı/puanlanmadı**.
  Doğru çekimserlik ve sonraki gözlem seçimi bu koşuda ölçülemedi.
- Tek çağrı17.624s; sunucu16.400s, yükleme4.882s, decode≈19.9token/s
  (yükleme/prompt hariç). Çağrı baseline başlangıcından≈215.6s'de
  tamamlandı;26çağrı/120s/1800s sınırları aşılmadı, retry veya ayar değişikliği yok.
- Çağrı/baseline örneklerinde pressure1/NORMAL, OS gösterge min%27;
  swap büyümesi0MiB, swapout0, swapin16sayfa. Compressor fiziksel
  başlangıç≈2947MiB, tepe≈4241MiB;
  Ollama RSS max4703392KiB, /api/ps allocation3349514112bayt/context32768.
  Bunlar tam birleşik bellek tepesi veya KV/buffer ayrımı değildir.
  Etkin parallelism/KV cache/flash-attention bilinmiyor; varsayılmadı.
- Yalnız deney modeli unload edildi, resident=[] doğrulandı. Sohbet kesintisi
  sonrası alınan20s toparlanma NORMAL; bu gecikmiş örnekler kesintisiz çağrı
  sonrası izlem değildir. Kesinti sonrası yeni model çağrısı yapılmadı.

Kaynaklar: [paket](https://ollama.com/library/gemma4:e2b-it-qat),
[üretici QAT kartı](https://huggingface.co/google/gemma-4-E2B-it-qat-q4_0-gguf),
[kurulu sürüm renderer](https://raw.githubusercontent.com/ollama/ollama/v0.35.0/model/renderers/gemma4.go).
Referans95/Manuel96 kapalı eski sonuçları korundu, skorlar birleştirilmedi.
Bu bilinen set kontrolü genel bug bounty yeterliliği veya API/otonom araştırma
kanıtı değildir. Üretim modeli/yetkileri, mevcut modeller ve kullanıcı verileri
korundu; dış hedef/ücretli API/Kali/fallback yok. Otomatik başka model veya
aynı vakaya göre prompt ayarı önerilmiyor; bu koşu donanım alımını gerekçelendirmez.
