# bugbounty_ai — State + Checkpoint + Audit Katmanı (Phase 0/1)

Bu depo, kalıcı ve **insan kontrollü** bir araştırma altyapısının *yürütmeden
bağımsız* (execution-agnostic) temelini içerir. Bu katman:

- **Hiçbir ağ eylemi yapmaz.**
- **Hiçbir hedefe karşı hiçbir şey çalıştırmaz.**
- Sadece şu üç soruyu güvenli biçimde cevaplar:
  1. Sistem şu anda hangi durumda? (**state machine**)
  2. Kesintiden sonra nereden devam edilir? (**checkpoint + recovery**)
  3. Ne oldu, kim yaptı? (**tamper-evident audit log**)

LLM'in yürüttüğü test eylemleri, exploit tetikleyen tool gateway'ı veya
"kendini geliştiren" saldırı stratejisi burada **yoktur** ve bu katmanın
kapsamına dahil değildir.

## Neden bu tasarım

| İlke (spec) | Buradaki karşılığı |
|---|---|
| §8 Pause/Resume çekirdek özellik | `SessionMachine.pause/resume`, pause'da otomatik checkpoint |
| §8/§9 "Eski duruma asla körü körüne güvenme" | `recover()` daima **PAUSED**'a iner; RUNNING'e otomatik geçmez |
| §9 Çökme sonrası mükerrer çalıştırmayı önle | `operations` idempotency defteri (`record_operation`) |
| §10 Anlamlı sınırlarda checkpoint | full snapshot + SHA-256 checksum; bozuk snapshot'ta bir öncekine düşer |
| §51 Emergency stop LLM'den bağımsız | dosya tabanlı **kill switch**; model'in bu katmanda hiçbir metodu yok |
| §59 Secret redaction | audit/checkpoint yazımından önce otomatik maskeleme |
| §73 Tamper-resistant audit | hash-chain'li append-only log + `verify_chain()` |
| §87 LAB varsayılan | `Settings` varsayılanı `LAB`; canlı mod açık `authorization_ack` ister |

## Dizin yapısı

```
bugbounty_ai/
├── core/         # actors, redaction, zaman
├── config/       # operating mode kapısı (LAB varsayılan)
├── control/      # state machine + durum tablosu
├── persistence/  # SQLite şema, audit (hash-chain), checkpoint + idempotency
├── scripts/      # donanım envanteri + çalıştırılabilir demo
└── tests/        # 22 test (pytest)
```

## Çalıştırma

```bash
# testler (harici bağımlılık yalnızca pytest)
python3 -m pytest bugbounty_ai/tests -q

# uçtan uca demo: gerçek disk üzerinde pause → çökme → recover → resume
python3 -m bugbounty_ai.scripts.demo_lifecycle

# donanım envanteri (KENDİ MAC'İNİZDE çalıştırın, sadece okur)
bash bugbounty_ai/scripts/inspect_hardware.sh
```

## Dürüst sınırlamalar (spec §95)

- **Tamper-*evident*, tamper-*proof* değil.** Yerelde yazma erişimi olan biri
  tüm hash zincirini yeniden hesaplayabilir. Uzak/append-only bir kopya
  ilerideki bir fazın işi.
- **Kill switch** dosya tabanlıdır; süreç düzeyinde gerçek bir out-of-band
  öldürme (ayrı watchdog süreci / sinyal) daha sonra eklenecek. Bu katman,
  dışarıdan konmuş bayrağa **saygı gösterir**.
- Redaction en iyi çabadır; ham kimlik bilgilerini detay payload'larına
  koymamak yine de aramaya kalmıştır.

## Sonraki adım

Bu temel oturduktan sonra doğal devamı **Scope Guard + Program Policy Parser**
(deterministik yetkilendirme sınırı) veya **Evidence + Report** katmanıdır —
ikisi de yürütmeden bağımsızdır. Araştırma motorunun *yürütme* döngüsüne
gelindiğinde sınır yeniden konuşulacaktır.
