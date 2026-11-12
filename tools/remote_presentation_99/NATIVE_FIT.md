# Native Gemma4 sığma kanıtı — Ollama0.35.0 / llama.cpp b11081

Bu dar kontrol yalnız sabit digestli31b-it-qat, metin system+user, think=false,
araç/görsel/geçmiş olmayan12istek içindir. Kesin token sayısı değildir.

## Render

Ollama renderer_resolution.go,31b adını gemma4-large'a çözer. Native renderer
system ve user içeriğine Go strings.TrimSpace uygular; oluşan dizge:
```
<bos><|turn>system\n{system}<turn|>\n<|turn>user\n{user}<turn|>\n<|turn>model\n<|channel>thought\n<channel|>
```
Buradaki \n gerçek newline'dır. Son boş thought bloğu31B'nin think=false biçimidir;
think=true işareti eklenmez. Şema/araç/geçmiş/modeldefault ek mesajları bu dar
istekte yoktur. runtime /api/show messages boş olmalı, template{{ .Prompt }},
tokenizer.ggml.model=gemma4; version ve tamdigest yeniden denetlenir.
System rolüyle başlayan istek default system'i ekletmez; gizli model messages
bulunursa kontrol reddeder. Wire JSON kaçışları/HTTP zarfı model prompt'u değildir.

## Yapılandırılmış çıktı

server/prompt.go renderPrompt yalnız messages/tools/think alır. routes.go
CompletionRequest.Prompt ve Format'ı ayrı geçirir. llm/llama_server.go
Completion JSON object format'ı JsonSchema olarak llama-server'a verir;
json_schema_to_grammar yolu sampling grammar'ına dönüşür. Şema metni bu rendered
prompt'a eklenmez. Grammar derleme hatası provider hatasıdır; sığma başarısı
şema derleme veya model doğruluğu garantisi değildir. Thinking-close grammar
sarmalaması da prompt'a şema veya başka metin eklemez.

## Muhafazakâr üst sınır

Ollama'nın LLAMA_CPP_VERSION dosyası b11081'e sabitler. Bu sürümde gemma4,
raw UTF-8 SPM tarzı BPE'dir; ASCIIspace U+2581'e çevrilir (1byte→3byte).
Newline bölme metni çoğaltmaz. BPE birleştirme sembolleri azaltır; bulunamayan
sembol en fazla normalize byte başına1byte-fallback token üretir. Special-token
parçalama, boş olmayan metni tek tokena dönüştürür ve sınırı artırmaz.
Bu BPE yolunda NFKC/char-map veya başka genişletici normalizasyon yoktur.
Dolayısıyla **yalnız ham UTF-8 byte sayısı genel güvenli sınır sayılmaz**;
boşluk genişlemesini eklemek gerekir:

`input_tokens_upper = rendered_UTF8_bytes + 2×ASCII_space_count + 2`

Son2, tokenizer'ın ekleyebileceği en fazla1BOS+1EOS içindir; keyfî pay değildir.
Ollama, Gemma4 forcedBOS nedeniyle rendered baştaki<bos>'u çıkarır ve backend
BOS ekler. Kontrol baştaki yazılıBOS byte'larını da saydığı için daha tutucudur.
Uygulama `upper + num_predict <= num_ctx` ister. Gerçek specialID/vocabulary
birleşmeleri bilinmeden bu sınır uygulanabilir; ağırlık/tokenizer indirmesi yok.

12tamistek freeze/validate/worker öncesinde denetlenir. Request hash'leri,
render hash'i, byte/boşluk terimleri, üst sınır ve çıktı rezervi plan.json'a
kaydedilir. Arbitrar1024pay ve şema-byte tahmini bu kontrolün yerine geçmez.
Provider'ın sonradan bildirdiği prompt_eval_count da upper'ı aşarsa durulur.
Ek mesaj/araç/görsel, delimiter, beklenmedik model/tokenizer/sürüm, overflow veya
hash farkında gönderim yok; operatör onayıyla atlama seçeneği yoktur.

## Sınır

Bu, incelenen resmî sürüm kaynaklarına ve güvenilen sürüm/digest metadata'sına
bağlı matematiksel üst sınırdır; uzak binary'nin kaynakla eşitliğinin kriptografik
kanıtı, tam token sayımı veya GPU kaynak kabulü değildir. A40'ta gerçek sürüm,
digest/native metadata,60sboşresident ve host/cgroup/GPU kabulü hâlâ gerekir.
Public Ollama API'sine sahte tokenize endpoint eklenmedi. Kaynaktaki /tokenize
llama-server'ın özel portuna aittir; bu çözüm onu çağırmaz veya modeli yüklemez.

## Resmî kaynaklar

- [Render ve boş thought](https://github.com/ollama/ollama/blob/v0.35.0/model/renderers/gemma4.go)
- [31B renderer seçimi](https://github.com/ollama/ollama/blob/v0.35.0/server/renderer_resolution.go)
- [Prompt ve ayrı format](https://github.com/ollama/ollama/blob/v0.35.0/server/prompt.go), [routes](https://github.com/ollama/ollama/blob/v0.35.0/server/routes.go)
- [BOS uyarlaması ve JsonSchema](https://github.com/ollama/ollama/blob/v0.35.0/llm/llama_server.go)
- [Backend pin](https://github.com/ollama/ollama/blob/v0.35.0/LLAMA_CPP_VERSION)
- [Gemma4 BPE/byte-fallback/space/BOS-EOS](https://github.com/ggml-org/llama.cpp/blob/b11081/src/llama-vocab.cpp)
- [Unicode split](https://github.com/ggml-org/llama.cpp/blob/b11081/src/unicode.cpp)

SOURCE_EVIDENCE.json incelenen dosyaların URL/SHA256'sını kaydeder.
