# OTP (Bir Martalik Kod) Bypass: Hujum, Aniqlash va Himoya
### Red vs Blue laboratoriya loyihasi — zaif web ilova misolida

**Muallif:** Muhammadali
**Yo'nalish:** Kiberxavfsizlik / AppSec · SOC
**Sana:** 2026-yil dekabr

---

## Qisqacha mazmun

Bu loyihada men o'quv maqsadida **ataylab zaif** qilingan 2 bosqichli (parol + OTP)
login tizimini qurdim, uning OTP tekshiruvini **brute-force** (kod terish) orqali
chetlab o'tdim (bypass), hujumni server loglaridan aniqladim, so'ng zaiflikni
yopib, xuddi shu hujumni takrorlab himoyaning ishlashini tasdiqladim.

Loyiha to'liq xavfsizlik tsiklini ko'rsatadi:

**Zaif ilovani qurish → Hujum (bypass) → Aniqlash → Himoya → Qayta tekshirish**

> Barcha testlar faqat shaxsiy, izolyatsiyalangan laboratoriyada o'tkazildi.
> "demostore" — bu namunaviy o'quv sayti, hech qanday real kompaniyaga bog'liq emas.
> Hech qanday real yoki ruxsatsiz tizimga hujum qilinmagan.

---

## Laboratoriya muhiti

| Rol | Tizim | IP manzil |
|---|---|---|
| Hujumchi | Kali Linux | 10.10.10.20 |
| Nishon (web server) | Ubuntu Server | 10.10.10.10 |

- Tarmoq: VirtualBox ichki tarmoq — internetdan izolyatsiyalangan
- Texnologiya: Python 3 + Flask (web ilova), Python `requests` (hujum skripti)

![Laboratoriya muhiti](docs/screenshots/01-lab.png)

---

## Nishon ilova: "demostore"

Oddiy onlayn do'kon sayti. Hisobga kirish 2 bosqichli:

1. **Parol** — foydalanuvchi nomi va parol (`alice` / `password123`)
2. **OTP** — server 6 xonali bir martalik kod yaratadi (haqiqiy saytda SMS bilan
   yuboriladi; laboratoriyada kod server konsoliga / logga chiqariladi)

Stsenariy: hujumchi parolni allaqachon biladi (sizib chiqqan yoki fishing orqali).
Faqat **OTP** uni akkauntdan ajratib turadi.

### Fayl tuzilmasi

```
otp-bypass-lab/
├── app/
│   ├── vulnerable_app.py     # ataylab zaif versiya
│   ├── secure_app.py         # himoyalangan versiya
│   ├── templates/            # login / otp / dashboard sahifalari
│   └── requirements.txt
├── attack/
│   └── otp_bruteforce.py     # OTP brute-force hujum skripti
├── detection/
│   └── analyze_logs.py       # loglardan hujumni aniqlovchi skript
├── logs/                     # ilova loglari (runtime'da yaratiladi)
└── docs/screenshots/         # hisobot skrinshotlari
```

---

## O'rnatish va ishga tushirish

**Nishon (Ubuntu Server, 10.10.10.10):**

```bash
git clone <repo-url> otp-bypass-lab
cd otp-bypass-lab
python3 -m venv venv
./venv/bin/python -m pip install -r app/requirements.txt

# Zaif versiyani ishga tushirish:
./venv/bin/python app/vulnerable_app.py
# Sayt 0.0.0.0:5000 da ochiladi (tarmoqdagi barcha mashinalarga ko'rinadi)
```

**Hujumchi (Kali, 10.10.10.20):** brauzerda `http://10.10.10.10:5000` ni ochib
ko'rish mumkin, hujum esa quyida.

---

## 1-bosqich — Zaiflik

Zaif ilovada OTP tekshiruvida uchta jiddiy kamchilik bor:

| Zaiflik | Nega xavfli |
|---|---|
| OTP urinishlari **cheklanmagan** (rate-limit yo'q) | Hujumchi cheksiz marta taxmin qiladi |
| OTP **eskirmaydi** (vaqt chegarasi yo'q) | Hujumchida cheksiz vaqt bor |
| Noto'g'ri OTP **sessiyani buzmaydi** | Bitta sessiyada minglab urinish qilinadi |

Natijada 6 xonali kod (1 000 000 variant) ham brute-force bilan topiladi.

> **Dizayn izohi:** OTP server xotirasida saqlanadi, cookie'da emas. Agar cookie'da
> saqlansa, hujumchi uni o'qib olardi; server tomonda saqlansa, uni faqat taxmin
> qilish (brute-force) mumkin — bu realistik stsenariy.

![Zaif login sahifasi](docs/screenshots/02-login.png)

---

## 2-bosqich — Hujum (OTP bypass)

Kali'dan brute-force skripti ishga tushiriladi. U bir marta parol bilan kirib
sessiya oladi, so'ng o'sha sessiyada kodlarni ko'p oqimda (parallel) terib chiqadi:

```bash
python3 attack/otp_bruteforce.py \
        --url http://10.10.10.10:5000 \
        --user alice --password password123 --threads 30
```

Natija (namuna):

```
[+] Got session cookie sid=7115386db89a...  now brute-forcing OTP
[+] SUCCESS! OTP found: 100904
[+] Tried 923 codes in 1.3 s (694/sec)
[+] The attacker is now logged in at http://10.10.10.10:5000/dashboard
```

OTP topildi — 2 bosqichli himoya **chetlab o'tildi**. Hujumchi dashboard'ga kirdi.

![Hujum muvaffaqiyatli](docs/screenshots/03-attack-success.png)

> **Eslatma:** haqiqiy 6 xonali oraliqda bu ~900k urinish bo'ladi. Laboratoriya
> demosini tezlashtirish uchun `DEMO_MODE` orqali kod oralig'i vaqtincha
> toraytirilgan. Zaiflikning mohiyati bundan o'zgarmaydi.

---

## 3-bosqich — Aniqlash (log tahlili)

Hujum loglarda baland iz qoldiradi. `analyze_logs.py` uni avtomatik topadi.
Ikki belgidan foydalanadi: **(1)** qisqa vaqtda ko'p `OTP_FAIL` (burst),
**(2)** kodlarning zich, ketma-ket blok bo'lib sinalgani (bu — bot belgisi).

```bash
python3 detection/analyze_logs.py --log logs/demostore.log --window 60 --threshold 10
```

Natija (namuna):

```
 [!] ACCOUNT BREACHED
     Source IP     : 10.10.10.20
     Target user   : alice
     Failed OTPs   : 923 total, 922 within 60s window
     Attack window : 20:55:28 -> 20:55:30
     Automation    : 93% range coverage (a contiguous block of codes was swept)
     OUTCOME       : OTP guessed! Login succeeded at 20:55:30
```

Normal foydalanuvchi hech qachon soniyada yuzlab ketma-ket kod kiritmaydi —
shuning uchun bu naqsh aniq hujum deb baholanadi.

![Aniqlash](docs/screenshots/04-detection.png)

---

## 4-bosqich — Himoya

`secure_app.py` da to'rt qatlamli himoya qo'shilgan. Har qatlam yuqoridagi aniq
bir zaiflikni yopadi:

| # | Himoya | Sozlama | Nimani yopadi |
|---|---|---|---|
| 1 | Urinishlar limiti (lockout) | 5 xatodan keyin akkaunt bloklanadi | cheksiz urinish |
| 2 | OTP eskirishi | kod 60 soniya amal qiladi | cheksiz vaqt |
| 3 | Rate-limit (IP bo'yicha) | daqiqasiga 5 urinish | yuqori tezlikdagi hujum |
| 4 | Gigiyena | yangi OTP har loginda, bir xil ("generic") xato xabari, constant-time taqqoslash, `BRUTE_FORCE_ALERT` signali | ma'lumot sizishi, timing hujum |

> **Nega lockout akkaunt bo'yicha?** Agar faqat sessiyaga bog'lansa, hujumchi
> qayta login qilib hisoblagichni nolga tushirardi. Akkaunt bloklansa, bu yordam
> bermaydi. (Eslatma: akkaunt lockout'i DoS uchun suiiste'mol qilinishi mumkin —
> real tizimlarda CAPTCHA, risk-skoring bilan yumshatiladi.)

### Himoyaning matematikasi

Brute-force muvaffaqiyati = **ruxsat etilgan urinishlar ÷ kalit maydoni**.

- Faqat lockout (5 urinish): 5 / 900 000 ≈ **0.0006%**
- Faqat eskirish (60s, ~1000 urinish/sek): ~60 000 / 900 000 ≈ **6.6%** / tsikl
- Uchalasi birga: amalda **nol**

![Himoya sozlamalari](docs/screenshots/05-defense.png)

---

## 5-bosqich — Qayta tekshirish

Xuddi shu hujum endi himoyalangan saytga qarshi ishga tushiriladi:

```bash
python3 attack/otp_bruteforce.py --url http://10.10.10.10:5000 \
        --user alice --password password123 --threads 30
```

Natija (namuna):

```
[-] OTP not found. The attack was stopped by the server.
[*] Server responses:
      HTTP 401 (wrong code)   x 4
      HTTP 423 (LOCKED)       x 996
      HTTP 429 (RATE LIMITED) x 1
```

Aniqlash skripti himoyalangan logni ham tahlil qiladi:

```
 [!] BRUTE-FORCE BLOCKED BY DEFENSES
     Source IP     : 10.10.10.20
     Defense log   : 1 alert(s), 996 lock/rate-limit response(s)
     OUTCOME       : stopped by the app — no breach
```

![Qayta hujum bloklandi](docs/screenshots/06-blocked.png)

---

## Natija: oldin va keyin

| | Zaif ilova | Himoyalangan ilova |
|---|---|---|
| Hujum natijasi | ✅ OTP topildi, akkaunt buzildi | ❌ OTP topilmadi |
| Server javobi | `302` (muvaffaqiyat) | `423 Locked`, `429 Too Many Requests` |
| Himoyachi xabari | yo'q (keyingi tahlil) | real-time `BRUTE_FORCE_ALERT` |
| Urinishlar | 900 000 gacha mumkin | 5 tadan keyin blok |

---

## Asosiy xulosalar

- **MFA/OTP o'zi yetarli emas** — tekshiruv rate-limit, eskirish va lockout bilan
  himoyalanmasa, uni brute-force bilan chetlab o'tish mumkin.
- Himoya **ko'p qatlamli** (defense-in-depth) bo'lishi kerak — bitta qatlam
  yetarli emas.
- Yaxshi **strukturalangan loglar** aniqlashni osonlashtiradi; ilovaning o'zi
  real-time ogohlantirish (alert) berishi eng samarali.
- Xato xabarlari **generic** bo'lishi kerak — hujumchiga ma'lumot bermaslik uchun.

## Haqiqiy dunyoda tavsiyalar

TOTP (authenticator ilova) yoki FIDO2/WebAuthn kaliti; server tomonda rate-limit
va account lockout; OTP uchun qisqa amal muddati va bir martalik ishlatish;
anomaliya aniqlash va SIEM'ga alert; shubhali kirishda qo'shimcha tekshiruv (step-up).

---

## Ogohlantirish

Bu loyiha **faqat o'quv maqsadida**. Zaif ilova (`vulnerable_app.py`) ataylab
xavfli qilingan — uni hech qachon internetga yoki real tizimga joylashtirmang.
Hujum skripti faqat o'zingizga tegishli, ruxsat etilgan laboratoriya nishoniga
qarshi ishlatilsin.
