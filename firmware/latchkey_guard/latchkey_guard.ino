// =====================================================================
//  Latchkey NAS Security & Power Controller — Firmware v3.3.1 (v3.3.0 + selectable relay polarity)
//  Board: ESP32 WROOM DevKit (38-pin)   Lib: LiquidCrystal_I2C (F. de Brabander)
//
//  v3.1 = v3.0 + the product flow:
//   * LCD roles:  ESP panel (state + sensors) / Pi panel (Pi+HDD stages and
//                 rotating info) / Power panel (always the same in all states)
//   * Self-check loader (SELF_CHECK_MS, cosmetic for demo), staged power-up,
//     "sending key" / "key sent" / unlocking / checking / starting app screens
//   * Protocol v3.1: PONG with stage + telemetry, ALERT, HALT QUAR
//   * New state ST_QUARANTINE: software alert (USB/NET/MAL/FS) -> HDD relay
//     off, Pi stays powered for the admin, key refused until reset
//   * Power panel from real measurements (pack V, adapter V, TP5100 CHG)
//   * Console "status" prints a key fingerprint (SHA-256 of the 32 raw key
//     bytes, first 8 hex chars) to compare with nas-luks-init on the Pi
//
//  Wiring: GPIO25 HDD relay, GPIO26 Pi relay (verified).  UART2: GPIO17 TX ->
//  USB-UART adapter RXD (1k in series), GPIO16 RX <- adapter TXD, GND common.
// =====================================================================

#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <WiFi.h>
#include <WebServer.h>
#include <DNSServer.h>
#include <Preferences.h>
#include <esp_system.h>
#include <esp_random.h>
#include "mbedtls/md.h"
#include "mbedtls/aes.h"

// ---------------------------------------------------------------------
// BUILD SWITCHES
// ---------------------------------------------------------------------
#define FW_VERSION           "v3.3.1"
#define PI_LINK_REQUIRED     1   // 1 = integrated build (Pi link live). 0 = bench mode without the Pi
#define LUKS_ENFORCED        1   // 1 = ONLINE only after the Pi fetched the key (set 0 only for pre-cutover tests)
#define POWER_SENSE_ENABLED  1   // power-sense circuits fitted and verified
#define RELAY_ACTIVE_HIGH    0   // 1: GPIO HIGH = relay ON, LOW/floating = OFF (active-high modules, or any module behind an NPN stage)
                                 // 0: GPIO LOW = relay ON (direct drive of an active-low opto module whose VCC is 3.3 V)
#define LED_EXPANDER_ENABLED 1   // 6 status LEDs on a PCF8574T at 0x23 (shared SDA/SCL)
#define LED_SELFTEST_AT_BOOT 1   // walk the 6 LEDs once at boot to verify wiring order
#define STAT_REPORT_ENABLED  1   // send hardware telemetry (STAT frames) to the Pi for the dashboard
#define INTEGRATION_TEST_MODE 0  // 1 = first cutover/integration day: the ESP waits 30 min for the Pi before quarantining. Set 0 for normal use.
#define CHG_USE_ADC          1   // CHG pad reads through a 100k/100k divider (2:1): read it as a voltage
#define CHG_ACTIVE_LEVEL     LOW // (digital mode only) level when charging
#define CHG_USE_PULLUP       0   // 1 if CHG is on a pin with an internal pull-up (e.g. GPIO13)

// =====================================================================
// §1  ENUMS
// =====================================================================
enum State {
  ST_PROVISION,
  ST_SELF_CHECK,
  ST_POWERING,
  ST_AWAIT_PI,
  ST_ONLINE,
  ST_MAINT_WEB,
  ST_MAINT_SHUTDOWN_WAIT,
  ST_MAINT_ACTIVE,
  ST_PANIC_HALT,
  ST_QUARANTINE,
  ST_LOCKED_OUT
};
enum PortalMode { PORTAL_NONE, PORTAL_MAINT, PORTAL_RESET, PORTAL_STATUS };
enum AlarmKind  { ALARM_NONE, ALARM_TAMPER, ALARM_LIGHT, ALARM_MOTION };
enum PendingAct { PA_NONE, PA_RESET, PA_ARM_EXIT };
enum PiStage    { PS_NONE, PS_BOOT, PS_KEY, PS_UNLOCK, PS_AUDIT, PS_START, PS_OK, PS_FAULT };

struct SensorSnap { bool tamperTripped, lightTripped, motionTripped, pirSettling; };

// =====================================================================
// §2  PINS
// =====================================================================
const int RELAY_HDD_PIN = 25;
const int RELAY_PI_PIN  = 26;
const int TAMPER_PIN    = 27;   // COM -> GND, INPUT_PULLUP, HIGH = open = TRIP (wire NC)
const int LDR_PIN       = 32;   // HIGH = light = TRIP
const int PIR_PIN       = 35;   // HIGH = motion = TRIP
const int BUZZER_PIN    = 14;   // active-LOW
const int BTN_PIN       = 33;   // -> GND
const int UART_RX_PIN   = 16;
const int UART_TX_PIN   = 17;
const int VBAT_SENSE_PIN = 34;  // pack P+ via 100k/22k + 100nF
const int VAC_SENSE_PIN  = 39;  // adapter P0 via 100k/22k + 100nF
const int CHG_STAT_PIN   = 36;  // TP5100 CHG (measure the pad first!)

#if RELAY_ACTIVE_HIGH
  #define RELAY_ON_LEVEL  HIGH
  #define RELAY_OFF_LEVEL LOW
#else
  #define RELAY_ON_LEVEL  LOW
  #define RELAY_OFF_LEVEL HIGH
#endif

const float VDIV_RATIO   = (100000.0f + 22000.0f) / 22000.0f;
const float VBAT_CAL     = 1.00f;     // tune against a multimeter
const float VAC_CAL      = 1.00f;
const float AC_PRESENT_V = 10.0f;
const float CHG_DIV_RATIO     = 2.0f;   // 100k + 100k divider on the TP5100 CHG pad
const float CHG_ACTIVE_BELOW_V = 1.5f;  // pad volts below this = charging (pad is pulled low by the TP5100)

// =====================================================================
// §3  TIMING
// =====================================================================
const uint32_t SELF_CHECK_MS        = 12000;   // loader length (cosmetic; sensors are watched the whole time)
const uint32_t PIR_WARMUP_MS        = 60000;
const uint32_t PI_BOOT_GRACE_MS     = 40000;   // only when PI_LINK_REQUIRED == 0
const uint32_t PI_READY_TIMEOUT_MS  = INTEGRATION_TEST_MODE ? 1800000UL : 300000UL;  // normal: Pi boot + unlock + audits ~1 min, 5 min margin
const uint32_t PI_PONG_TIMEOUT_MS   = 30000;
const uint32_t PING_MS              = 2000;
const uint32_t KEY_SHOW_MS          = 4000;    // "sending key" bar (display only)
const uint32_t PORTAL_WINDOW_MS     = 180000;
const uint32_t MAINT_BASE_MS        = 600000;
const uint32_t MAINT_EXTEND_MS      = 300000;
const uint32_t MAINT_MAX_TOTAL_MS   = 1800000;
const uint32_t MAINT_HALT_TIMEOUT_MS = 35000;   // drain 15 s + stop + unmount, with margin
const uint32_t MAINT_CUT_DELAY_MS   = 12000;   // after HALTED let the Pi finish a normal poweroff (measure it, then tune)
const uint32_t PI_SHUTDOWN_GRACE_MS = 8000;    // only when PI_LINK_REQUIRED == 0
const uint32_t PANIC_GRACE_MS       = 5000;    // max wait for the Pi to confirm HALTED (lock takes about 0.3 s); 0 = instant cut
const uint32_t PANIC_CUT_DELAY_MS   = 12000;   // after HALTED the Pi shuts down gracefully; cut power after this (tune from the measured poweroff time)
const uint32_t QUAR_GRACE_MS        = 5000;
const uint32_t QUAR_CUT_DELAY_MS    = 500;
const uint32_t ROTATE_MS            = 5000;
const uint32_t PRESS_SETTLE_MS      = 800;
const uint32_t LCD_UPDATE_MS        = 250;
const uint32_t TELE_STALE_MS        = 15000;
const uint32_t STAT_MS              = 2000;    // hardware telemetry period (also sent on every state change)
const uint8_t  MAX_KEY_SERVES       = 3;

const uint32_t BEEP_TAMPER_MS = 100;
const uint32_t BEEP_LIGHT_MS  = 250;
const uint32_t BEEP_MOTION_MS = 500;

// =====================================================================
// §4  SECURITY CONFIG
// =====================================================================
const char*    AP_SSID           = "NAS-Sec";
const uint8_t  LOGIN_MAX_FAILS   = 5;
const uint32_t LOGIN_COOLDOWN_MS = 60000;
const uint32_t PBKDF2_ITERS      = 4000;

// =====================================================================
// §5  LCD PANELS (auto-detected). Change the addresses to match your hardware.
// =====================================================================
const uint8_t ADDR_ESP = 0x27;   // ESP state + sensors
const uint8_t ADDR_PI  = 0x26;   // Pi + HDD stages / info   (A0 pad soldered)
const uint8_t ADDR_LED = 0x23;   // PCF8574T LED expander (A2 pad soldered)
const uint8_t ADDR_PWR = 0x25;   // Power + battery          (A1 pad soldered)

struct Panel {
  LiquidCrystal_I2C lcd;
  bool present;
  char buf[2][17];
  explicit Panel(uint8_t addr) : lcd(addr, 16, 2), present(false) { buf[0][0] = 0; buf[1][0] = 0; }
};
Panel PE(ADDR_ESP), PP(ADDR_PI), PWRP(ADDR_PWR);

// =====================================================================
// §6  GLOBAL STATE
// =====================================================================
Preferences nvm;
bool panicLatched = false;
char panicReason[16] = "NONE";
bool provisioned = false;
bool hddOn = false, piOn = false;

bool buzzerState = false;
uint32_t lastBuzzerMs = 0, beepPeriodMs = 0;

uint32_t pressTimes[3] = {0, 0, 0};
uint8_t  pendingPresses = 0;
bool     btnWasDown = false;
uint32_t btnDownAtMs = 0;

WebServer portal(80);
DNSServer dns;
bool portalOn = false;
uint32_t portalStartMs = 0;
uint8_t  loginFails = 0;
uint32_t loginBlockUntil = 0;
PortalMode portalMode = PORTAL_NONE;
PendingAct pendingAct = PA_NONE;
char sessionTok[33];
bool sessionValid = false;
State resetReturnState = ST_LOCKED_OUT;

State state = ST_SELF_CHECK;
uint32_t stateEnteredMs = 0;
uint32_t pirReadyAtMs = 0;
uint32_t maintEndsAtMs = 0, maintHardEndMs = 0;
uint32_t rotateAtMs = 0;
uint8_t  rotateIdx = 0;
uint32_t lastLcdUpdateMs = 0;
uint32_t panicToneStartMs = 0;

char lcdHintLine0[17] = "", lcdHintLine1[17] = "";
uint32_t hintUntilMs = 0;

// ---- Pi link ----
uint8_t pairKey[32];
bool    pairLoaded = false;
char    rxBuf[320];
size_t  rxLen = 0;
bool    rxOver = false;
uint8_t pingNonce[8];
bool    pingOutstanding = false;
uint32_t lastPingMs = 0, lastPongMs = 0;
uint8_t haltNonce[8];
bool    piHalted = false;
uint32_t haltedAtMs = 0;
bool    piReadyOk = false;
bool    keyServed = false;
uint32_t keySentAtMs = 0;
uint8_t keyServes = 0;
uint8_t seenPn[4][8];   uint8_t seenIdx = 0;
uint8_t seenAl[8][8];   uint8_t seenAlIdx = 0;
PiStage piStage = PS_NONE;
bool    quarHddCut = false;
uint32_t badFrames = 0;

bool     teleValid = false;
uint32_t teleAtMs = 0;
char     teleIp[16] = "", teleTsIp[16] = "";
int      teleUsedGB = -1, teleTotalGB = -1, teleCpu = -1, teleRam = -1, teleTemp = -1, teleUpKB = -1, teleDownKB = -1;

// ---- power sensing ----
struct PowerSnap { float vac, vbat; bool ac, charging; int pct; };
PowerSnap pw = {0, 0, false, false, 0};
uint32_t lastPowerMs = 0;
bool powerInit = false;

// ---- hardware telemetry / status LEDs ----
bool     statDue = true;
uint32_t lastStatMs = 0;
uint32_t statSeq = 0;
char     statBid[17] = "0000000000000000";   // random per boot; lets the Pi tell a reboot from a replay
bool     ledPresent = false;
uint8_t  ledLast = 0xFF;
uint32_t lastLedMs = 0;
// LED i (0..5) is wired to this PCF8574 port bit (LCD-header pins 4,5,6,11,12,13 = P0,P1,P2,P4,P5,P6).
// Change the table if your module is wired differently.
const uint8_t LED_BIT[6] = {0, 1, 2, 4, 5, 6};

// ---- console ----
char conBuf[160];
size_t conLen = 0;

// =====================================================================
// §7  PROTOTYPES
// =====================================================================
void gotoState(State s);
void triggerPanic(const char* why, AlarmKind a);
void enterQuarantine(const char* why);
void portalStart(PortalMode mode);
void portalStop();
void maintenanceConfirmed();
void maintenanceEndEarly();
void resetConfirmed();
void sendHalt(const char* reason);
void sendStat();

// =====================================================================
// §8  UTILITIES
// =====================================================================
static inline bool reached(uint32_t now, uint32_t t) { return (int32_t)(now - t) >= 0; }
// Time since t, never negative. A plain (now - t) wraps to ~4 billion when t is slightly in the future of
// 'now' (for example a state entered a few ms after 'now' was sampled). That made the panic grace
// look expired instantly in v3.2.0-v3.2.3 and cut the relays in the same loop iteration as the tamper.
static inline uint32_t since(uint32_t now, uint32_t t) { return reached(now, t) ? (uint32_t)(now - t) : 0; }
static void wipe(void* p, size_t n) { volatile uint8_t* v = (volatile uint8_t*)p; while (n--) *v++ = 0; }

static void hexOut(const uint8_t* in, size_t n, char* out) {
  static const char* H = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) { out[2 * i] = H[in[i] >> 4]; out[2 * i + 1] = H[in[i] & 15]; }
  out[2 * n] = 0;
}
static int hexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}
static bool hexIn(const char* s, size_t n, uint8_t* out) {
  if (strlen(s) != 2 * n) return false;
  for (size_t i = 0; i < n; i++) {
    int h = hexVal(s[2 * i]), l = hexVal(s[2 * i + 1]);
    if (h < 0 || l < 0) return false;
    out[i] = (uint8_t)((h << 4) | l);
  }
  return true;
}
static bool ctEq(const uint8_t* a, const uint8_t* b, size_t n) {
  uint8_t d = 0;
  for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
  return d == 0;
}
static void hmac256(const uint8_t* key, size_t kl, const uint8_t* data, size_t dl, uint8_t out[32]) {
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, kl, data, dl, out);
}
static void sha256(const uint8_t* data, size_t dl, uint8_t out[32]) {
  mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), data, dl, out);
}
static void randBytes(uint8_t* b, size_t n) { esp_fill_random(b, n); }

static void pbkdf2(const char* pw_, const uint8_t salt[16], uint32_t iters, uint8_t out[32]) {
  uint8_t blk[20], u[32], t[32];
  memcpy(blk, salt, 16);
  blk[16] = 0; blk[17] = 0; blk[18] = 0; blk[19] = 1;
  size_t pl = strlen(pw_);
  hmac256((const uint8_t*)pw_, pl, blk, 20, u);
  memcpy(t, u, 32);
  for (uint32_t i = 1; i < iters; i++) {
    hmac256((const uint8_t*)pw_, pl, u, 32, u);
    for (int j = 0; j < 32; j++) t[j] ^= u[j];
  }
  memcpy(out, t, 32);
  wipe(u, 32); wipe(t, 32);
}

// =====================================================================
// §9  NVM
// =====================================================================
void nvmLoad() {
  nvm.begin("nas-sec", false);
  provisioned = nvm.getBool("prov", false);
  panicLatched = nvm.getBool("panic", false);
  String r = nvm.getString("preason", "UNKNOWN");
  snprintf(panicReason, sizeof(panicReason), "%s", r.c_str());
  loginFails = nvm.getUChar("fails", 0);
  pairLoaded = (nvm.getBytes("pair", pairKey, 32) == 32);
  nvm.end();
}
void nvmPanicSet(const char* why) {
  panicLatched = true;
  snprintf(panicReason, sizeof(panicReason), "%s", why);
  nvm.begin("nas-sec", false);
  nvm.putBool("panic", true);
  nvm.putString("preason", String(panicReason));
  nvm.end();
}
void nvmPanicClear() {
  panicLatched = false;
  snprintf(panicReason, sizeof(panicReason), "NONE");
  loginFails = 0;
  nvm.begin("nas-sec", false);
  nvm.putBool("panic", false);
  nvm.putString("preason", "");
  nvm.putUChar("fails", 0);
  nvm.end();
}
void nvmSaveFails() {
  nvm.begin("nas-sec", false);
  nvm.putUChar("fails", loginFails);
  nvm.end();
}

bool credStore(char pfx, const char* user, const char* pass) {
  char ku[3] = {pfx, 'u', 0}, ks[3] = {pfx, 's', 0}, kh[3] = {pfx, 'h', 0};
  uint8_t salt[16], h[32];
  randBytes(salt, 16);
  pbkdf2(pass, salt, PBKDF2_ITERS, h);
  nvm.begin("nas-sec", false);
  nvm.putString(ku, user);
  nvm.putBytes(ks, salt, 16);
  nvm.putBytes(kh, h, 32);
  nvm.end();
  wipe(h, 32);
  return true;
}
bool credCheck(char pfx, const String& u, const String& p) {
  if (p.length() == 0 || p.length() > 64 || u.length() > 24) return false;
  char ku[3] = {pfx, 'u', 0}, ks[3] = {pfx, 's', 0}, kh[3] = {pfx, 'h', 0};
  uint8_t salt[16], stored[32], calc[32];
  nvm.begin("nas-sec", false);
  String su = nvm.getString(ku, "");
  size_t a = nvm.getBytes(ks, salt, 16);
  size_t b = nvm.getBytes(kh, stored, 32);
  nvm.end();
  if (a != 16 || b != 32) return false;
  pbkdf2(p.c_str(), salt, PBKDF2_ITERS, calc);
  bool hok = ctEq(calc, stored, 32);
  bool uok = (su == u);
  wipe(calc, 32);
  return hok && uok;
}
bool provisionComplete() {
  nvm.begin("nas-sec", false);
  bool ok = nvm.getBytesLength("mh") == 32 && nvm.getBytesLength("rh") == 32 &&
            nvm.getBytesLength("key") == 32 && nvm.getBytesLength("pair") == 32 &&
            nvm.getString("ap", "").length() >= 8;
  nvm.end();
  return ok;
}

// =====================================================================
// §10 RELAYS & BUZZER
// =====================================================================
// Each relay pin is configured as OUTPUT exactly once (first call), in the order that was
// verified glitch-free on the real hardware: pinMode(OUTPUT) then the level. After that only
// digitalWrite() is used, so the pins are never re-configured (the main loop calls relaysOffAll()
// continuously while locked or in maintenance).
static bool relayPinReady[2] = {false, false};
static void relayDrive(int pin, bool on) {
  bool& ready = (pin == RELAY_HDD_PIN) ? relayPinReady[0] : relayPinReady[1];
  if (!ready) { pinMode(pin, OUTPUT); ready = true; }
  digitalWrite(pin, on ? RELAY_ON_LEVEL : RELAY_OFF_LEVEL);
}
void relayHdd(bool on) { relayDrive(RELAY_HDD_PIN, on); hddOn = on; }
void relayPi(bool on)  { relayDrive(RELAY_PI_PIN,  on); piOn  = on; }
void relaysOffAll()    { relayPi(false); relayHdd(false); }
bool relaysEnergized() { return hddOn || piOn; }

void buzzerSilent() { beepPeriodMs = 0; buzzerState = false; digitalWrite(BUZZER_PIN, HIGH); }
void buzzerSetPeriod(uint32_t ms) { beepPeriodMs = ms; lastBuzzerMs = millis(); }
void buzzerTick() {
  if (beepPeriodMs == 0) return;
  uint32_t now = millis();
  if (now - lastBuzzerMs >= beepPeriodMs) {
    lastBuzzerMs = now;
    buzzerState = !buzzerState;
    digitalWrite(BUZZER_PIN, buzzerState ? LOW : HIGH);
  }
}

// =====================================================================
// §11 SENSORS & PANIC
// =====================================================================
SensorSnap readSensors(uint32_t now) {
  SensorSnap s;
  s.tamperTripped = (digitalRead(TAMPER_PIN) == HIGH);
  s.lightTripped  = (digitalRead(LDR_PIN) == HIGH);
  s.motionTripped = (digitalRead(PIR_PIN) == HIGH);
  s.pirSettling   = !reached(now, pirReadyAtMs);
  if (s.pirSettling) s.motionTripped = false;
  return s;
}
AlarmKind alarmOf(const SensorSnap& s) {
  if (s.tamperTripped) return ALARM_TAMPER;
  if (s.lightTripped)  return ALARM_LIGHT;
  if (s.motionTripped) return ALARM_MOTION;
  return ALARM_NONE;
}
const char* alarmName(AlarmKind k) {
  switch (k) {
    case ALARM_TAMPER: return "TAMPER";
    case ALARM_LIGHT:  return "LIGHT";
    case ALARM_MOTION: return "MOTION";
    default:           return "UNKNOWN";
  }
}
uint32_t beepFor(AlarmKind a) {
  return a == ALARM_TAMPER ? BEEP_TAMPER_MS : a == ALARM_LIGHT ? BEEP_LIGHT_MS : BEEP_MOTION_MS;
}
bool isSensorReason() {
  return !strcmp(panicReason, "TAMPER") || !strcmp(panicReason, "LIGHT") || !strcmp(panicReason, "MOTION");
}

// Physical alarm: abrupt lock on the Pi, then everything off.
void triggerPanic(const char* why, AlarmKind a) {
  bool live = relaysEnergized();
  Serial.printf("[%lu] PANIC %s live=%d pairLoaded=%d link=%d graceMs=%lu cutDelayMs=%lu\n", (unsigned long)millis(), why,
                (int)live, (int)pairLoaded, (int)PI_LINK_REQUIRED, (unsigned long)PANIC_GRACE_MS, (unsigned long)PANIC_CUT_DELAY_MS);
  if (live && PANIC_GRACE_MS == 0) relaysOffAll();
  nvmPanicSet(why);
  sendStat();                          // let the Pi record the alarm (sensor states, latched, reason) before the HALT
  buzzerSetPeriod(a == ALARM_NONE ? BEEP_MOTION_MS : beepFor(a));
  if (portalOn && portalMode != PORTAL_STATUS) portalStop();   // status page may still report the trip
#if PI_LINK_REQUIRED
  if (live && PANIC_GRACE_MS > 0 && pairLoaded) {
    sendHalt(why);                       // TAMPER | LIGHT | MOTION
    gotoState(ST_PANIC_HALT);
    return;
  }
#endif
  relaysOffAll();
  gotoState(ST_LOCKED_OUT);
}

// Software alert: lock the disk, keep the Pi powered for the admin.
void enterQuarantine(const char* why) {
  Serial.printf("[ESP] QUARANTINE: %s\n", why);
  nvmPanicSet(why);
  sendStat();
  buzzerSetPeriod(BEEP_MOTION_MS);
  panicToneStartMs = millis();
  if (portalOn) portalStop();
  quarHddCut = !hddOn;
#if PI_LINK_REQUIRED
  if (pairLoaded) sendHalt("QUAR");
#endif
  gotoState(ST_QUARANTINE);
}

void checkSensorsAndPanicIfArmed(uint32_t now) {
  if (state == ST_PROVISION || state == ST_MAINT_ACTIVE ||
      state == ST_PANIC_HALT || state == ST_LOCKED_OUT) return;
  AlarmKind a = alarmOf(readSensors(now));
  if (a != ALARM_NONE) triggerPanic(alarmName(a), a);   // also escalates quarantine -> full cut
}

// =====================================================================
// §12 POWER SENSING
// =====================================================================
static float readVolts(int pin, float cal) {
  uint32_t acc = 0;
  for (int i = 0; i < 16; i++) acc += analogReadMilliVolts(pin);
  return (acc / 16.0f) / 1000.0f * VDIV_RATIO * cal;
}
static int packPercent(float v) {          // 2S Li-ion open-circuit curve (estimate)
  static const float V[] = {6.4f, 6.8f, 7.0f, 7.2f, 7.4f, 7.6f, 7.8f, 8.0f, 8.2f, 8.4f};
  static const int   P[] = {0,    8,    20,   35,   50,   65,   80,   90,   96,   100};
  if (v <= V[0]) return 0;
  if (v >= V[9]) return 100;
  for (int i = 1; i < 10; i++)
    if (v < V[i]) return P[i - 1] + (int)((v - V[i - 1]) * (P[i] - P[i - 1]) / (V[i] - V[i - 1]));
  return 100;
}
void powerTick(uint32_t now) {
#if POWER_SENSE_ENABLED
  if (powerInit && now - lastPowerMs < 500) return;
  lastPowerMs = now;
  float a = readVolts(VAC_SENSE_PIN, VAC_CAL);
  float b = readVolts(VBAT_SENSE_PIN, VBAT_CAL);
  if (!powerInit) { pw.vac = a; pw.vbat = b; powerInit = true; }
  else { pw.vac += 0.3f * (a - pw.vac); pw.vbat += 0.2f * (b - pw.vbat); }
  pw.ac = pw.ac ? (pw.vac > AC_PRESENT_V - 1.0f) : (pw.vac > AC_PRESENT_V);
#if CHG_USE_ADC
  {
    uint32_t acc = 0;
    for (int i = 0; i < 8; i++) acc += analogReadMilliVolts(CHG_STAT_PIN);
    float padV = (acc / 8.0f) / 1000.0f * CHG_DIV_RATIO;
    pw.charging = pw.ac && (padV < CHG_ACTIVE_BELOW_V);
  }
#else
  pw.charging = pw.ac && (digitalRead(CHG_STAT_PIN) == CHG_ACTIVE_LEVEL);
#endif
  pw.pct = packPercent(pw.vbat);
#else
  (void)now;
#endif
}

// =====================================================================
// §13 LCD
// =====================================================================
bool i2cPresent(uint8_t addr) { Wire.beginTransmission(addr); return Wire.endTransmission() == 0; }
void panelInit(Panel& p, uint8_t addr) {
  p.present = i2cPresent(addr);
  if (!p.present) return;
  p.lcd.init(); p.lcd.backlight();
  memset(p.buf, 0, sizeof(p.buf));
}
void lcdsInit() {
  Wire.begin(21, 22);
  panelInit(PE, ADDR_ESP); panelInit(PP, ADDR_PI); panelInit(PWRP, ADDR_PWR);
}
void lcdPut(Panel& p, int row, const char* txt) {
  if (!p.present) return;
  char f[17];
  snprintf(f, sizeof(f), "%-16.16s", txt);
  if (strncmp(p.buf[row], f, 16) != 0) {
    p.lcd.setCursor(0, row);
    p.lcd.print(f);
    memcpy(p.buf[row], f, 17);
  }
}
void formatMmss(char* buf, size_t sz, uint32_t ms) {
  uint32_t t = ms / 1000;
  snprintf(buf, sz, "%02u:%02u", (unsigned)((t / 60) % 100), (unsigned)(t % 60));
}
uint32_t maintRemainingMs() {
  int32_t d = (int32_t)(maintEndsAtMs - millis());
  return d > 0 ? (uint32_t)d : 0;
}
static void makeBar(char* out, int cells, int filled) {
  if (filled > cells) filled = cells;
  if (filled < 0) filled = 0;
  for (int i = 0; i < cells; i++) out[i] = (i < filled) ? '#' : ' ';
  out[cells] = 0;
}
static void sensorLine(char* out, size_t sz, const SensorSnap& s) {
  snprintf(out, sz, "T:%s L:%s P:%s", s.tamperTripped ? "YES" : "NO", s.lightTripped ? "YES" : "NO",
           s.pirSettling ? "--" : (s.motionTripped ? "YES" : "NO"));
}

// =====================================================================
// §14 ESP <-> Pi LINK (protocol v3.1)
// =====================================================================
void sendFrame(const char* body) {
  if (!pairLoaded) return;
  uint8_t mac[32]; char macHex[65];
  hmac256(pairKey, 32, (const uint8_t*)body, strlen(body), mac);
  hexOut(mac, 32, macHex);
  Serial2.print(body); Serial2.print('*'); Serial2.print(macHex); Serial2.print('\n');
}
void sendPing() {
  randBytes(pingNonce, 8);
  char h[17], b[32];
  hexOut(pingNonce, 8, h);
  snprintf(b, sizeof(b), "PING:%s", h);
  sendFrame(b);
  pingOutstanding = true;
  lastPingMs = millis();
}
void sendHalt(const char* reason) {          // MAINT | TAMPER | LIGHT | MOTION | QUAR
  randBytes(haltNonce, 8);
  piHalted = false;
  char h[17], r[16], b[48];
  hexOut(haltNonce, 8, h);
  snprintf(r, sizeof(r), "%s", reason);
  for (char* c = r; *c; c++) if (*c == ' ' || *c == ':' || *c == '*') *c = '_';
  snprintf(b, sizeof(b), "HALT:%s:%s", h, r);
  sendFrame(b);
}
static const char* const STATE_NAMES[] = {"PROVISION", "SELFCHK", "POWERING", "AWAITPI", "ONLINE", "MAINTWEB",
                                          "MAINTSHUT", "MAINT", "PANICHALT", "QUAR", "LOCKED"};

// Hardware telemetry for the dashboard (ESP -> Pi), authenticated like every other frame:
//   STAT:<bid>:<seq>:<state>:<sens>:<relays>:<src>:<vac10>:<vbat10>:<pct>:<chg>:<armed>:<latched>:<reason>:<up_s>:<fw>
//   sens = 3 digits tamper/light/pir (0 ok, 1 tripped, 2 settling); relays = hdd,pi ('1' on); src A|B|U;
//   vac10/vbat10 = volts x10 (-1 unknown); pct -1 unknown; chg/armed/latched 0|1; reason has no spaces.
void sendStat() {
#if STAT_REPORT_ENABLED
  if (!pairLoaded || !piOn) return;
  SensorSnap sn = readSensors(millis());
  char sens[4] = { sn.tamperTripped ? '1' : '0', sn.lightTripped ? '1' : '0',
                   sn.pirSettling ? '2' : (sn.motionTripped ? '1' : '0'), 0 };
  char rl[3] = { hddOn ? '1' : '0', piOn ? '1' : '0', 0 };
  bool armed = !(state == ST_PROVISION || state == ST_MAINT_ACTIVE || state == ST_PANIC_HALT || state == ST_LOCKED_OUT);
  char reason[16];
  snprintf(reason, sizeof(reason), "%s", panicLatched ? panicReason : "NONE");
  for (char* c = reason; *c; c++) if (*c == ' ' || *c == ':' || *c == '*') *c = '_';
#if POWER_SENSE_ENABLED
  int vac = (int)(pw.vac * 10.0f + 0.5f), vbat = (int)(pw.vbat * 10.0f + 0.5f);
  char src = pw.ac ? 'A' : 'B';
  int pct = pw.pct, chg = pw.charging ? 1 : 0;
#else
  int vac = -1, vbat = -1, pct = -1, chg = 0;
  char src = 'U';
#endif
  char body[200];
  snprintf(body, sizeof(body), "STAT:%s:%lu:%s:%s:%s:%c:%d:%d:%d:%d:%d:%d:%s:%lu:%s",
           statBid, (unsigned long)(++statSeq), STATE_NAMES[state], sens, rl, src, vac, vbat, pct, chg,
           armed ? 1 : 0, panicLatched ? 1 : 0, reason, (unsigned long)(millis() / 1000UL), FW_VERSION);
  sendFrame(body);
  lastStatMs = millis();
  statDue = false;
#endif
}

bool pnSeen(const uint8_t* p) { for (int i = 0; i < 4; i++) if (!memcmp(seenPn[i], p, 8)) return true; return false; }
void pnRemember(const uint8_t* p) { memcpy(seenPn[seenIdx & 3], p, 8); seenIdx++; }
bool alSeen(const uint8_t* p) { for (int i = 0; i < 8; i++) if (!memcmp(seenAl[i], p, 8)) return true; return false; }
void alRemember(const uint8_t* p) { memcpy(seenAl[seenAlIdx & 7], p, 8); seenAlIdx++; }

void serveUnlock(const uint8_t pn[8]) {
  uint8_t luks[32];
  nvm.begin("nas-sec", false);
  size_t n = nvm.getBytes("key", luks, 32);
  nvm.end();
  char pnHex[17];
  hexOut(pn, 8, pnHex);
  if (n != 32) {
    char b[40]; snprintf(b, sizeof(b), "NOKEY:%s", pnHex);
    sendFrame(b);
    return;
  }
  uint8_t en[8], info[19], ek[32], nc[16] = {0}, sb[16], ct[32];
  randBytes(en, 8);
  memcpy(info, "ENC", 3); memcpy(info + 3, pn, 8); memcpy(info + 11, en, 8);
  hmac256(pairKey, 32, info, 19, ek);
  memcpy(nc, en, 8);
  size_t off = 0;
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, ek, 256);
  mbedtls_aes_crypt_ctr(&aes, 32, &off, nc, sb, luks, ct);
  mbedtls_aes_free(&aes);
  char enHex[17], ctHex[65], body[120];
  hexOut(en, 8, enHex); hexOut(ct, 32, ctHex);
  snprintf(body, sizeof(body), "UNLOCK:%s:%s:%s", pnHex, enHex, ctHex);
  sendFrame(body);
  wipe(luks, 32); wipe(ek, 32); wipe(sb, 16); wipe(ct, 32); wipe(nc, 16);
  keyServed = true;
  keySentAtMs = millis();
  keyServes++;
  Serial.println("[ESP] key served");
}

static PiStage stageFromStr(const char* s) {
  if (!strcmp(s, "BOOT"))   return PS_BOOT;
  if (!strcmp(s, "KEY"))    return PS_KEY;
  if (!strcmp(s, "UNLOCK")) return PS_UNLOCK;
  if (!strcmp(s, "AUDIT"))  return PS_AUDIT;
  if (!strcmp(s, "START"))  return PS_START;
  if (!strcmp(s, "OK"))     return PS_OK;
  return PS_FAULT;
}
static const char* quarReasonForCode(const char* code) {
  if (!strcmp(code, "USB")) return "EXT USB";
  if (!strcmp(code, "NET")) return "NEW NET";
  if (!strcmp(code, "MAL")) return "MALWARE";
  if (!strcmp(code, "FS"))  return "FS CHANGED";
  return "PI FAULT";
}
static int toIntOrNeg(const char* s) { return s[0] ? atoi(s) : -1; }

void onPiStage(const char* st) {
  PiStage prev = piStage;
  piStage = stageFromStr(st);
  if (piStage != prev) Serial.printf("[ESP] pi stage %s\n", st);
  if (state != ST_AWAIT_PI && state != ST_ONLINE) return;
  if (piStage == PS_FAULT) { enterQuarantine(quarReasonForCode(st)); return; }
  if (piStage == PS_OK) piReadyOk = true;
}

void handleFrame(char* line) {
  char* star = strrchr(line, '*');
  if (!star) return;
  *star = 0;
  const char* macHex = star + 1;
  uint8_t macRx[32], macCalc[32];
  if (!pairLoaded || !hexIn(macHex, 32, macRx)) { badFrames++; return; }
  hmac256(pairKey, 32, (const uint8_t*)line, strlen(line), macCalc);
  if (!ctEq(macRx, macCalc, 32)) { badFrames++; return; }

  char* f[14]; int nf = 0;
  char* p = line;
  f[nf++] = p;
  while (*p && nf < 14) { if (*p == ':') { *p = 0; f[nf++] = p + 1; } p++; }

  uint8_t nonce[8];
  if (!strcmp(f[0], "HELLO") && nf >= 2 && hexIn(f[1], 8, nonce)) {
    if ((state == ST_AWAIT_PI || state == ST_ONLINE) && keyServes < MAX_KEY_SERVES && !pnSeen(nonce)) {
      pnRemember(nonce);
      serveUnlock(nonce);
    }
  } else if (!strcmp(f[0], "PONG") && nf >= 3 && hexIn(f[1], 8, nonce)) {
    if (pingOutstanding && !memcmp(nonce, pingNonce, 8)) {
      pingOutstanding = false;
      lastPongMs = millis();
      if (nf >= 12) {
        snprintf(teleIp, sizeof(teleIp), "%s", f[3]);
        snprintf(teleTsIp, sizeof(teleTsIp), "%s", f[4]);
        teleUsedGB = toIntOrNeg(f[5]);  teleTotalGB = toIntOrNeg(f[6]);
        teleCpu = toIntOrNeg(f[7]);     teleRam = toIntOrNeg(f[8]);   teleTemp = toIntOrNeg(f[9]);
        teleUpKB = toIntOrNeg(f[10]);   teleDownKB = toIntOrNeg(f[11]);
        teleValid = true; teleAtMs = lastPongMs;
      }
      onPiStage(f[2]);
    }
  } else if (!strcmp(f[0], "ALERT") && nf >= 3 && hexIn(f[1], 8, nonce)) {
    if ((state == ST_AWAIT_PI || state == ST_ONLINE || state == ST_MAINT_WEB) && !alSeen(nonce)) {
      alRemember(nonce);
      enterQuarantine(quarReasonForCode(f[2]));
    }
  } else if (!strcmp(f[0], "HALTED") && nf >= 2 && hexIn(f[1], 8, nonce)) {
    if (!memcmp(nonce, haltNonce, 8)) { piHalted = true; haltedAtMs = millis(); Serial.printf("[%lu] Pi HALTED ack\n", (unsigned long)millis()); }
  }
}

void uartTick(uint32_t now) {
  while (Serial2.available()) {
    char c = (char)Serial2.read();
    if (c == '\r') continue;
    if (c == '\n') {
      if (!rxOver && rxLen > 0) { rxBuf[rxLen] = 0; handleFrame(rxBuf); }
      rxLen = 0; rxOver = false;
      continue;
    }
    if (rxLen < sizeof(rxBuf) - 1) rxBuf[rxLen++] = c; else rxOver = true;
  }
  if (pairLoaded && (state == ST_AWAIT_PI || state == ST_ONLINE) && since(now, lastPingMs) >= PING_MS) sendPing();
  if (STAT_REPORT_ENABLED && piOn && pairLoaded && (statDue || since(now, lastStatMs) >= STAT_MS)) sendStat();
}

// =====================================================================
// §15 BUTTON
// =====================================================================
void onSinglePress() {
  if (state == ST_ONLINE) { gotoState(ST_MAINT_WEB); portalStart(PORTAL_MAINT); }
}
void onTriplePress() {
  if (state != ST_LOCKED_OUT && state != ST_QUARANTINE) return;
  AlarmKind a = alarmOf(readSensors(millis()));
  if (a != ALARM_NONE) {
    const char* fix = (a == ALARM_TAMPER) ? "1. CLOSE TAMPER " :
                      (a == ALARM_LIGHT)  ? "2. REMOVE LIGHT " : "3. STAY STILL   ";
    snprintf(lcdHintLine0, sizeof(lcdHintLine0), "CANNOT RESET!   ");
    snprintf(lcdHintLine1, sizeof(lcdHintLine1), "%s", fix);
    hintUntilMs = millis() + 4000;
    return;
  }
  resetReturnState = state;
  gotoState(ST_MAINT_WEB);
  portalStart(PORTAL_RESET);
}
void buttonTask(uint32_t now) {
  bool down = (digitalRead(BTN_PIN) == LOW);
  if (down && !btnWasDown) btnDownAtMs = now;
  if (!down && btnWasDown && now - btnDownAtMs > 30) {
    pressTimes[(pendingPresses >= 3 ? 0 : pendingPresses)] = now;
    pendingPresses++;
  }
  btnWasDown = down;
  if (pendingPresses >= 3) { onTriplePress(); pendingPresses = 0; return; }
  if (pendingPresses > 0 && now - pressTimes[pendingPresses - 1] > PRESS_SETTLE_MS) {
    if (pendingPresses == 1) onSinglePress();
    pendingPresses = 0;
  }
}

// =====================================================================
// §16 PORTAL
// =====================================================================
const char PAGE_CSS[] =
  "<style>body{font-family:sans-serif;background:#0f1420;color:#e7ecf3;margin:0;padding:24px}"
  "h2{margin:0 0 4px}small{color:#8fa0b3}"
  ".c{max-width:420px;margin:auto;background:#161d2b;padding:18px;border-radius:12px}"
  "input{width:100%;padding:10px;margin:6px 0;border:1px solid #2a3346;border-radius:8px;background:#0f1420;color:#e7ecf3;box-sizing:border-box}"
  "button{width:100%;padding:12px;margin:6px 0;border:none;border-radius:8px;background:#1f6feb;color:#fff;font-weight:600}"
  ".alt{background:#238636}.cd{font-size:28px;margin:12px 0;font-weight:700}</style>";

void portalSendPage(int code, const String& title, const String& body) {
  String html = "<!DOCTYPE html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>"
              + title + "</title>" + PAGE_CSS + "</head><body><div class=c>" + body + "</div></body></html>";
  portal.sendHeader("Cache-Control", "no-store");
  portal.send(code, "text/html", html);
}
void portalRedirect(const char* to) {
  portal.sendHeader("Location", to);
  portal.send(302, "text/plain", "");
}
void sessionNew() {
  uint8_t r[16]; randBytes(r, 16);
  hexOut(r, 16, sessionTok);
  sessionValid = true;
}
bool sessionOk() {
  if (!sessionValid || !portal.hasHeader("Cookie")) return false;
  String c = portal.header("Cookie");
  int i = c.indexOf("sid=");
  if (i < 0) return false;
  String v = c.substring(i + 4, i + 36);
  if (v.length() != 32) return false;
  return ctEq((const uint8_t*)v.c_str(), (const uint8_t*)sessionTok, 32);
}
uint32_t cooldownFor(uint8_t fails) {
  if (fails < LOGIN_MAX_FAILS) return 0;
  uint32_t sh = fails - LOGIN_MAX_FAILS;
  if (sh > 6) sh = 6;
  return LOGIN_COOLDOWN_MS << sh;
}

void portalHandleRoot() {
  if (portalMode == PORTAL_STATUS) { portalRedirect("/status"); return; }
  if (portalMode == PORTAL_MAINT && sessionOk() &&
      (state == ST_MAINT_SHUTDOWN_WAIT || state == ST_MAINT_ACTIVE)) { portalRedirect("/maint"); return; }
  if (state != ST_MAINT_WEB) { portalSendPage(503, "Closed", "<h2>Portal Closed</h2>"); return; }
  if (portalMode == PORTAL_MAINT) {
    portalSendPage(200, "NAS Maintenance",
      "<h2>Maintenance Access</h2><small>Sign in to disarm sensors &amp; power down safely.</small>"
      "<form method=POST action=/login><input name=u placeholder='Username' required autocomplete=off>"
      "<input type=password name=p placeholder='Password' required>"
      "<button>START MAINTENANCE</button></form>");
  } else {
    portalSendPage(200, "NAS Reset",
      "<h2>Re-arm NAS</h2><small>Enter the reset key to clear the lockout.</small>"
      "<form method=POST action=/login><input name=u placeholder='Username' required autocomplete=off>"
      "<input type=password name=p placeholder='Reset Key' required>"
      "<button>CLEAR LOCKOUT</button></form>");
  }
}
void portalHandleLogin() {
  uint32_t now = millis();
  if (state != ST_MAINT_WEB) { portalSendPage(503, "Closed", "<h2>Portal Closed</h2>"); return; }
  if (!reached(now, loginBlockUntil)) {
    char m[64]; snprintf(m, sizeof(m), "<h2>Rate Limited</h2><small>Wait %us.</small>", (unsigned)((loginBlockUntil - now) / 1000 + 1));
    portalSendPage(429, "Cooldown", m);
    return;
  }
  String u = portal.arg("u"), p = portal.arg("p");
  bool ok = (portalMode == PORTAL_MAINT) ? credCheck('m', u, p) : credCheck('r', u, p);
  if (ok) {
    if (loginFails) { loginFails = 0; nvmSaveFails(); }
    if (portalMode == PORTAL_MAINT) {
      sessionNew();
      portal.sendHeader("Set-Cookie", String("sid=") + sessionTok + "; Path=/; HttpOnly; SameSite=Strict");
      portalSendPage(200, "Authorized", "<h2>Authorized</h2><p>Shutting down the Pi cleanly...</p><meta http-equiv=refresh content='2;url=/maint'>");
      maintenanceConfirmed();
    } else {
      portalSendPage(200, "Authorized", "<h2>Reset accepted</h2><p>Checking sensors...</p><meta http-equiv=refresh content='1;url=/status'>");
      pendingAct = PA_RESET;
    }
  } else {
    if (loginFails < 250) loginFails++;
    nvmSaveFails();
    if (loginFails >= LOGIN_MAX_FAILS) loginBlockUntil = millis() + cooldownFor(loginFails);
    snprintf(lcdHintLine0, sizeof(lcdHintLine0), "AUTH FAILURE    ");
    snprintf(lcdHintLine1, sizeof(lcdHintLine1), "DENIED %u        ", (unsigned)loginFails);
    hintUntilMs = millis() + 4000;
    portalSendPage(401, "Denied", "<h2>Access Denied</h2>");
  }
}
void portalHandleMaint() {
  if (portalMode != PORTAL_MAINT || !sessionOk()) { portalRedirect("/"); return; }
  if (state == ST_MAINT_SHUTDOWN_WAIT) {
    portalSendPage(200, "Shutting down",
      "<h2>Shutting down</h2><small>Waiting for the Pi to finish transfers, unmount and close the encrypted volume. Do NOT open the case yet.</small>"
      "<meta http-equiv=refresh content='2'>");
    return;
  }
  if (state != ST_MAINT_ACTIVE) { portalSendPage(503, "Unavailable", "<h2>Maintenance Inactive</h2>"); return; }
  char t[16]; formatMmss(t, sizeof(t), maintRemainingMs());
  String body = "<h2>Maintenance Active</h2><small>Sensors disarmed &amp; power isolated.</small>"
                "<div class=cd>" + String(t) + " remaining</div>"
                "<form method=POST action=/act><input type=hidden name=a value=arm><button class=alt>ARM &amp; EXIT NOW</button></form>"
                "<form method=POST action=/act><input type=hidden name=a value=add5><button>ADD +5 MINUTES</button></form>"
                "<meta http-equiv=refresh content='5'>";
  portalSendPage(200, "Maintenance", body);
}
void portalHandleAction() {
  if (portalMode != PORTAL_MAINT || !sessionOk() || state != ST_MAINT_ACTIVE) { portalRedirect("/"); return; }
  String a = portal.arg("a");
  if (a == "add5") {
    uint32_t cand = maintEndsAtMs + MAINT_EXTEND_MS;
    if ((int32_t)(cand - maintHardEndMs) > 0) cand = maintHardEndMs;
    maintEndsAtMs = cand;
    portalRedirect("/maint");
  } else if (a == "arm") {
    portalSendPage(200, "Arming", "<h2>Arming system</h2><p>Close the case. Sensors re-arm and the NAS powers up.</p><meta http-equiv=refresh content='1;url=/status'>");
    pendingAct = PA_ARM_EXIT;
  } else {
    portalRedirect("/maint");
  }
}
void portalHandleStatus() {
  if (portalMode != PORTAL_STATUS) { portalRedirect("/"); return; }
  String body;
  if (state == ST_SELF_CHECK) {
    uint32_t pct = ((millis() - stateEnteredMs) * 100UL) / SELF_CHECK_MS;
    if (pct > 100) pct = 100;
    char pc[8]; snprintf(pc, sizeof(pc), "%u%%", (unsigned)pct);
    body = String("<h2>Accepted</h2><small>Checking sensors. Keep the case closed and stay still.</small><div class=cd>") + pc + "</div>";
  } else if (state == ST_LOCKED_OUT) {
    body = "<h2>Locked again</h2><small>A sensor tripped (" + String(panicReason) + "). Clear it, then press the button 3 times.</small>";
  } else {
    body = "<h2>Sensors OK</h2><small>NAS is powering up. You can disconnect from this Wi-Fi.</small>";
  }
  body += "<meta http-equiv=refresh content='1'>";
  portalSendPage(200, "Status", body);
}
void portalRoutesInit() {
  portal.on("/", portalHandleRoot);
  portal.on("/status", portalHandleStatus);
  portal.on("/login", HTTP_POST, portalHandleLogin);
  portal.on("/maint", portalHandleMaint);
  portal.on("/act", HTTP_POST, portalHandleAction);
  portal.onNotFound([]() { portalRedirect("/"); });
  static const char* hk[] = {"Cookie"};
  portal.collectHeaders(hk, 1);
}
void portalStart(PortalMode mode) {
  if (portalOn) portalStop();
  char ap[70];
  nvm.begin("nas-sec", false);
  String s = nvm.getString("ap", "");
  nvm.end();
  snprintf(ap, sizeof(ap), "%s", s.c_str());
  portalMode = mode;
  sessionValid = false;
  pendingAct = PA_NONE;
  WiFi.mode(WIFI_AP);
  WiFi.softAP(AP_SSID, ap, 6, 0, 2);
  wipe(ap, sizeof(ap));
  dns.start(53, "*", WiFi.softAPIP());
  portal.begin();
  portalOn = true;
  portalStartMs = millis();
}
void portalStop() {
  if (!portalOn) return;
  portal.stop();
  dns.stop();
  WiFi.softAPdisconnect(true);
  WiFi.mode(WIFI_OFF);
  portalOn = false;
  portalMode = PORTAL_NONE;
  sessionValid = false;
}
void portalTick() {
  if (!portalOn) return;
  dns.processNextRequest();
  portal.handleClient();
  if (pendingAct == PA_RESET)    { pendingAct = PA_NONE; resetConfirmed();      return; }
  if (pendingAct == PA_ARM_EXIT) { pendingAct = PA_NONE; maintenanceEndEarly(); return; }
  if (portalMode == PORTAL_STATUS) {                 // close the AP once the check is over
    uint32_t el = millis() - stateEnteredMs;
    if ((state == ST_SELF_CHECK && el > SELF_CHECK_MS + 5000UL) || (state != ST_SELF_CHECK && el > 4000UL)) portalStop();
    return;
  }
  if (state == ST_MAINT_WEB && millis() - portalStartMs >= PORTAL_WINDOW_MS) {
    PortalMode m = portalMode;
    portalStop();
    gotoState(m == PORTAL_MAINT ? ST_ONLINE : resetReturnState);
  }
}

// =====================================================================
// §17 STATE MACHINE
// =====================================================================
void gotoState(State s) {
  state = s;
  uint32_t now = millis();
  stateEnteredMs = now;
  rotateAtMs = now + ROTATE_MS;
  rotateIdx = 0;
  Serial.printf("[%lu] state -> %d\n", (unsigned long)millis(), (int)s);
  statDue = true;
  switch (s) {
    case ST_PROVISION:
      relaysOffAll();
      break;
    case ST_SELF_CHECK:
      relaysOffAll();
      pirReadyAtMs = now + PIR_WARMUP_MS;
      piReadyOk = false; keyServed = false; keyServes = 0; piStage = PS_NONE;
      pingOutstanding = false; teleValid = false; quarHddCut = false;
      break;
    case ST_POWERING:
      relayHdd(true);
      break;
    case ST_AWAIT_PI:
      lastPingMs = now - PING_MS;
      break;
    case ST_ONLINE:
      lastPongMs = now;
      break;
    case ST_MAINT_SHUTDOWN_WAIT:
      piHalted = false;
#if PI_LINK_REQUIRED
      sendHalt("MAINT");
#endif
      break;
    case ST_MAINT_ACTIVE:
      relaysOffAll();
      maintEndsAtMs  = now + MAINT_BASE_MS;
      maintHardEndMs = now + MAINT_MAX_TOTAL_MS;
      break;
    case ST_LOCKED_OUT:
      relaysOffAll();
      panicToneStartMs = now;
      break;
    default: break;
  }
}

void handleStateTransitions(uint32_t now) {
  uint32_t elapsed = since(now, stateEnteredMs);
  switch (state) {
    case ST_SELF_CHECK:
      if (elapsed >= SELF_CHECK_MS) {
        AlarmKind a = alarmOf(readSensors(now));
        if (a != ALARM_NONE) triggerPanic(alarmName(a), a);
        else gotoState(ST_POWERING);
      }
      break;

    case ST_POWERING:
      if (!piOn && elapsed >= 1200) relayPi(true);
      if (elapsed >= 1500) gotoState(ST_AWAIT_PI);
      break;

    case ST_AWAIT_PI:
#if PI_LINK_REQUIRED
      if (piReadyOk && (!LUKS_ENFORCED || keyServed)) gotoState(ST_ONLINE);
      else if (elapsed >= PI_READY_TIMEOUT_MS) enterQuarantine("PI TIMEOUT");
#else
      if (elapsed >= PI_BOOT_GRACE_MS) gotoState(ST_ONLINE);
#endif
      break;

    case ST_MAINT_SHUTDOWN_WAIT:
#if PI_LINK_REQUIRED
      if ((piHalted && since(now, haltedAtMs) >= MAINT_CUT_DELAY_MS) || elapsed >= MAINT_HALT_TIMEOUT_MS)
        gotoState(ST_MAINT_ACTIVE);
#else
      if (elapsed >= PI_SHUTDOWN_GRACE_MS) gotoState(ST_MAINT_ACTIVE);
#endif
      break;

    case ST_MAINT_ACTIVE:
      relaysOffAll();
      if (reached(now, maintEndsAtMs)) { if (portalOn) { portalMode = PORTAL_STATUS; sessionValid = false; } gotoState(ST_SELF_CHECK); }
      break;

    case ST_PANIC_HALT:
      if (piHalted) {                         // Pi locked the disk and is shutting down gracefully
        if (since(now, haltedAtMs) >= PANIC_CUT_DELAY_MS) { Serial.printf("[%lu] panic: cutting power (HALTED + delay)\n", (unsigned long)now); gotoState(ST_LOCKED_OUT); }
      } else if (elapsed >= PANIC_GRACE_MS) {   // Pi did not answer: cut anyway
        Serial.printf("[%lu] panic: cutting power (no HALTED within grace)\n", (unsigned long)now);
        gotoState(ST_LOCKED_OUT);
      }
      break;

    case ST_QUARANTINE:
      if (!quarHddCut && ((piHalted && since(now, haltedAtMs) >= QUAR_CUT_DELAY_MS) || elapsed >= QUAR_GRACE_MS)) {
        relayHdd(false);                       // disk power off, Pi stays up for the admin
        quarHddCut = true;
      }
      if (beepPeriodMs != 0 && since(now, panicToneStartMs) > 15000) buzzerSilent();
      break;

    case ST_LOCKED_OUT:
      relaysOffAll();
      break;

    default: break;
  }
}

void maintenanceConfirmed() { gotoState(ST_MAINT_SHUTDOWN_WAIT); }
void maintenanceEndEarly()  { if (portalOn) { portalMode = PORTAL_STATUS; sessionValid = false; } gotoState(ST_SELF_CHECK); }
void resetConfirmed()       { nvmPanicClear(); buzzerSilent(); if (portalOn) { portalMode = PORTAL_STATUS; sessionValid = false; } gotoState(ST_SELF_CHECK); }

// =====================================================================
// §17b STATUS LEDs (PCF8574T at 0x23, LEDs sink current: bit 0 = LED on)
//   LED1 power | LED2 sensors | LED3 Pi & HDD | LED4 audit & NAS app | LED5 tamper | LED6 power source
// =====================================================================
#if LED_EXPANDER_ENABLED
static void ledWrite(uint8_t pins) {
  Wire.beginTransmission(ADDR_LED);
  Wire.write(pins);
  Wire.endTransmission();
}
void ledsInit() {
  ledPresent = i2cPresent(ADDR_LED);
  if (!ledPresent) { Serial.println("[ESP] status LEDs: no PCF8574 at 0x23"); return; }
  ledWrite(0xFF);
#if LED_SELFTEST_AT_BOOT
  for (int i = 0; i < 6; i++) { ledWrite((uint8_t)(0xFF & ~(1 << LED_BIT[i]))); delay(120); }
  ledWrite(0xFF);
#endif
  ledLast = 0xFF;
}
static bool blinkOn(uint32_t now, uint32_t halfMs) { return ((now / halfMs) & 1UL) == 0; }

// bit i of the result = LED i+1 lit
static uint8_t ledWanted(uint32_t now) {
  bool slow = blinkOn(now, 500), mid = blinkOn(now, 250), fast = blinkOn(now, 100);
  bool L[6] = {true, false, false, false, false, false};          // LED1 solid once setup is done
  bool sensorAlarm = (state == ST_PANIC_HALT) || (state == ST_LOCKED_OUT && isSensorReason());
  bool piLost = PI_LINK_REQUIRED && state == ST_ONLINE && since(now, lastPongMs) > PI_PONG_TIMEOUT_MS;

  switch (state) {
    case ST_PROVISION:  L[1] = slow; break;
    case ST_SELF_CHECK: L[1] = mid; break;                                    // checking sensors
    case ST_POWERING:
    case ST_AWAIT_PI:
      L[1] = true;
      L[2] = (piStage == PS_NONE) ? mid : true;                               // relays/Pi booting -> Pi answers
      L[3] = (keyServed || piStage >= PS_KEY) ? mid : false;                  // key release, audits, app launch
      break;
    case ST_ONLINE:
    case ST_MAINT_WEB:
      L[1] = true; L[2] = piLost ? mid : true; L[3] = true; break;
    case ST_MAINT_SHUTDOWN_WAIT:
      L[1] = true; L[2] = mid; L[3] = mid; break;                             // shutting down
    case ST_MAINT_ACTIVE:
      break;                                                                  // sensors disarmed, Pi and HDD off
    case ST_QUARANTINE:
      L[1] = true; L[2] = quarHddCut ? slow : true; L[3] = fast; break;       // Pi up, disk locked, audit fault
    case ST_PANIC_HALT:
    case ST_LOCKED_OUT:
      if (sensorAlarm) { L[1] = fast; L[4] = true; }                          // tamper LED on, Pi/app LEDs off
      else             { L[1] = true; L[3] = fast; }                          // latched software fault
      break;
  }
#if POWER_SENSE_ENABLED
  L[5] = pw.ac ? true : mid;                                                  // solid on AC, 2 blinks/s on battery
#endif
  uint8_t lit = 0;
  for (int i = 0; i < 6; i++) if (L[i]) lit |= (uint8_t)(1 << i);
  return lit;
}
void ledTick(uint32_t now) {
  if (!ledPresent || since(now, lastLedMs) < 50) return;
  lastLedMs = now;
  uint8_t lit = ledWanted(now), pins = 0xFF;
  for (int i = 0; i < 6; i++) if (lit & (1 << i)) pins &= (uint8_t)~(1 << LED_BIT[i]);
  if (pins != ledLast) { ledWrite(pins); ledLast = pins; }
}
#else
void ledsInit() {}
void ledTick(uint32_t) {}
#endif

// =====================================================================
// §18 DISPLAY
// =====================================================================
void renderPowerPanel() {
#if POWER_SENSE_ENABLED
  char l0[17], l1[17];
  if (pw.ac) {
    snprintf(l0, sizeof(l0), "ON AC  %4.1fV", pw.vac);
    snprintf(l1, sizeof(l1), pw.charging ? "Charging: %3d%%" : "Battery: %3d%%", pw.pct);
  } else {
    snprintf(l0, sizeof(l0), "ON BATTERY %3.1fV", pw.vbat);
    snprintf(l1, sizeof(l1), "Charge: %3d%%", pw.pct);
  }
  lcdPut(PWRP, 0, l0); lcdPut(PWRP, 1, l1);
#else
  lcdPut(PWRP, 0, "PWR: N/A");
  lcdPut(PWRP, 1, "BAT: N/A");
#endif
}

void renderLcdScreens(uint32_t now) {
  if (now - lastLcdUpdateMs < LCD_UPDATE_MS) return;
  lastLcdUpdateMs = now;
  renderPowerPanel();

  char a[17], b[17], sens[24];
  uint32_t elapsed = since(now, stateEnteredMs);
  SensorSnap s = readSensors(now);
  sensorLine(sens, sizeof(sens), s);

  switch (state) {
    case ST_PROVISION:
      lcdPut(PE, 0, "UNPROVISIONED");
      lcdPut(PE, 1, "USB console 115k");
      lcdPut(PP, 0, "setkey setpair");
      lcdPut(PP, 1, "setmaint setap..");
      break;

    case ST_SELF_CHECK: {
      int pct = (int)((elapsed * 100UL) / SELF_CHECK_MS); if (pct > 100) pct = 100;
      char bar[11]; makeBar(bar, 10, pct / 10);
      snprintf(b, sizeof(b), "[%s]%3d%%", bar, pct);
      if (portalOn && portalMode == PORTAL_STATUS && elapsed < 3000) {
        lcdPut(PE, 0, "ACCEPTED!");
        lcdPut(PE, 1, "Checking Sensors");
      } else {
        lcdPut(PE, 0, "Checking Sensors");
        lcdPut(PE, 1, b);
      }
      lcdPut(PP, 0, "Pi & HDD:");
      lcdPut(PP, 1, "Safe, unpowered");
      break;
    }

    case ST_POWERING:
      lcdPut(PE, 0, "ESP POWERED OK");
      lcdPut(PE, 1, sens);
      lcdPut(PP, 0, piOn ? "HDD:ON  Pi:ON" : "HDD:ON  Pi:WAIT");
      lcdPut(PP, 1, "Sequential pwr");
      break;

    case ST_AWAIT_PI: {
      // ---- ESP panel ----
      lcdPut(PE, 0, "SENSORS: OK");
      if (!keyServed) {
        lcdPut(PE, 1, piStage == PS_NONE ? "Waiting for Pi" : "Pi asking key");
      } else if (since(now, keySentAtMs) < KEY_SHOW_MS) {
        char bar[7]; makeBar(bar, 6, (int)((since(now, keySentAtMs) * 6UL) / KEY_SHOW_MS));
        snprintf(b, sizeof(b), "Key out [%s]", bar);
        lcdPut(PE, 1, b);
      } else if (piStage >= PS_AUDIT) {
        lcdPut(PE, 1, "Pi self-check..");
      } else {
        lcdPut(PE, 1, "LUKS key sent");
      }
      // ---- Pi panel ----
      if (piStage == PS_NONE && !keyServed) {
        snprintf(b, sizeof(b), "OS booting %us", (unsigned)(elapsed / 1000));
        lcdPut(PP, 0, "Pi POWERING ON");
        lcdPut(PP, 1, b);
      } else if (!keyServed) {
        lcdPut(PP, 0, "Pi is booted");
        lcdPut(PP, 1, "Getting LUKS key");
      } else if (piStage <= PS_UNLOCK) {
        lcdPut(PP, 0, "Pi is booted");
        lcdPut(PP, 1, "Unlocking HDD");
      } else if (piStage == PS_AUDIT) {
        lcdPut(PP, 0, "HDD UNLOCKED");
        lcdPut(PP, 1, "Checking malware");
      } else {
        char bar[4]; makeBar(bar, 3, 1 + (int)((now / 600UL) % 3));
        snprintf(b, sizeof(b), "Starting APP %s", bar);
        lcdPut(PP, 0, "Pi & HDD safe");
        lcdPut(PP, 1, b);
      }
      break;
    }

    case ST_ONLINE: {
      bool piLost = PI_LINK_REQUIRED && (since(now, lastPongMs) > PI_PONG_TIMEOUT_MS);
      lcdPut(PE, 0, "ESP: SENSORS OK");
      lcdPut(PE, 1, sens);
      if (piLost) {
        lcdPut(PP, 0, "Pi LINK LOST!");
        lcdPut(PP, 1, "Check USB-UART");
        break;
      }
      bool fresh = teleValid && (since(now, teleAtMs) < TELE_STALE_MS);
      bool xfer = fresh && ((teleUpKB > 0) || (teleDownKB > 0));
      uint8_t n = xfer ? 4 : 3;
      if (reached(now, rotateAtMs)) { rotateAtMs = now + ROTATE_MS; rotateIdx = (rotateIdx + 1) % n; }
      if (rotateIdx >= n) rotateIdx = 0;
      if (rotateIdx == 0) {
        if (fresh && teleTotalGB > 0) snprintf(b, sizeof(b), "Stor:%d/%dGB", teleUsedGB, teleTotalGB);
        else snprintf(b, sizeof(b), "Stor: --");
        lcdPut(PP, 0, "NAS: SECURE");
        lcdPut(PP, 1, b);
      } else if (rotateIdx == 1) {
        snprintf(a, sizeof(a), "L:%s", (fresh && teleIp[0]) ? teleIp : "--");
        snprintf(b, sizeof(b), "T:%s", (fresh && teleTsIp[0]) ? teleTsIp : "--");
        lcdPut(PP, 0, a); lcdPut(PP, 1, b);
      } else if (rotateIdx == 2) {
        if (fresh && teleCpu >= 0) snprintf(a, sizeof(a), "CPU:%d%% RAM:%d%%", teleCpu, teleRam);
        else snprintf(a, sizeof(a), "CPU:-- RAM:--");
        if (fresh && teleTemp >= 0) snprintf(b, sizeof(b), "Temp:%dC", teleTemp);
        else snprintf(b, sizeof(b), "Temp:--");
        lcdPut(PP, 0, a); lcdPut(PP, 1, b);
      } else {
        snprintf(a, sizeof(a), "UP  %.1f MB/s", teleUpKB > 0 ? teleUpKB / 1024.0f : 0.0f);
        snprintf(b, sizeof(b), "DN  %.1f MB/s", teleDownKB > 0 ? teleDownKB / 1024.0f : 0.0f);
        lcdPut(PP, 0, a); lcdPut(PP, 1, b);
      }
      break;
    }

    case ST_MAINT_WEB: {
      uint32_t used = since(now, portalStartMs);
      char t[16]; formatMmss(t, sizeof(t), used < PORTAL_WINDOW_MS ? PORTAL_WINDOW_MS - used : 0);
      snprintf(b, sizeof(b), "Closes in %s", t);
      bool isReset = (portalMode == PORTAL_RESET);
      if (now < hintUntilMs) {
        lcdPut(PE, 0, lcdHintLine0); lcdPut(PE, 1, lcdHintLine1);
      } else {
        lcdPut(PE, 0, "AP: NAS-Sec");
        lcdPut(PE, 1, "Go: 192.168.4.1");
      }
      lcdPut(PP, 0, isReset ? "REARM PORTAL" : "MAINT PORTAL");
      lcdPut(PP, 1, b);
      break;
    }

    case ST_MAINT_SHUTDOWN_WAIT: {
      char t[16]; formatMmss(t, sizeof(t), MAINT_BASE_MS);
      snprintf(a, sizeof(a), "Maint: %s", t);
      lcdPut(PE, 0, a);
      lcdPut(PE, 1, piHalted ? "Pi halted" : "Wait for Pi off");
      lcdPut(PP, 0, "Pi,HDD & APP:");
      lcdPut(PP, 1, "Shutting down");
      break;
    }

    case ST_MAINT_ACTIVE: {
      char t[16]; formatMmss(t, sizeof(t), maintRemainingMs());
      snprintf(a, sizeof(a), "Maint: %s", t);
      lcdPut(PE, 0, a);
      lcdPut(PE, 1, "Sensors Unarmed");
      lcdPut(PP, 0, "NAS: INACTIVE");
      lcdPut(PP, 1, "Maintenance on");
      break;
    }

    case ST_PANIC_HALT:
      snprintf(b, sizeof(b), "%-.14s", panicReason);
      lcdPut(PE, 0, "PANIC! LOCKING");
      lcdPut(PE, 1, b);
      lcdPut(PP, 0, piHalted ? "Volume locked" : "Closing LUKS...");
      lcdPut(PP, 1, piHalted ? "Pi shutting down" : "Stopping NAS app");
      break;

    case ST_QUARANTINE: {
      const char* m0 = !strcmp(panicReason, "EXT USB") ? "EXT DEVICE FOUND" :
                       !strcmp(panicReason, "NEW NET") ? "NEW NETWORK DEV" :
                       !strcmp(panicReason, "MALWARE") ? "MALWARE FOUND" :
                       !strcmp(panicReason, "FS CHANGED") ? "FILES CHANGED" : "PI FAULT";
      if (now < hintUntilMs) {
        lcdPut(PE, 0, lcdHintLine0); lcdPut(PE, 1, lcdHintLine1);
      } else {
        lcdPut(PE, 0, m0);
        lcdPut(PE, 1, "CONTACT ADMIN");
      }
      lcdPut(PP, 0, "NAS LOCKED");
      lcdPut(PP, 1, "Press 3x: reset");
      break;
    }

    case ST_LOCKED_OUT: {
      if (beepPeriodMs != 0 && (since(now, panicToneStartMs) > 30000)) buzzerSilent();
      AlarmKind al = alarmOf(s);
      if (now < hintUntilMs) {
        lcdPut(PE, 0, lcdHintLine0); lcdPut(PE, 1, lcdHintLine1);
      } else if (isSensorReason()) {
        snprintf(a, sizeof(a), "TRIPPED:%-6.6s", panicReason);
        snprintf(b, sizeof(b), "NOW:%-11.11s", al == ALARM_NONE ? "ALL CLEAR" : alarmName(al));
        lcdPut(PE, 0, a); lcdPut(PE, 1, b);
      } else {
        lcdPut(PE, 0, panicReason);
        lcdPut(PE, 1, "CONTACT ADMIN");
      }
      lcdPut(PP, 0, "NAS LOCKED");
      lcdPut(PP, 1, "Press 3x: reset");
      break;
    }
  }
}

// =====================================================================
// §19 USB CONSOLE (ST_PROVISION or ST_MAINT_ACTIVE only)
// =====================================================================
void consoleExec(char* line) {
  char* sp;
  char* cmd = strtok_r(line, " ", &sp);
  if (!cmd) return;
  char* a1 = strtok_r(NULL, " ", &sp);
  char* a2 = strtok_r(NULL, " ", &sp);
  uint8_t tmp[32];

  if (!strcmp(cmd, "help")) {
    Serial.println("setkey <64hex>        LUKS key (32 raw bytes)");
    Serial.println("setpair <64hex>       ESP<->Pi pairing secret");
    Serial.println("setmaint <user> <pass>    (pass 8-64 chars, no spaces)");
    Serial.println("setreset <user> <pass>");
    Serial.println("setap <pass>          AP WPA2 password (8-63)");
    Serial.println("status | commit (provision only) | factory YES");
  } else if (!strcmp(cmd, "status")) {
    nvm.begin("nas-sec", false);
    Serial.printf("key:%d pair:%d maint:%d reset:%d ap:%d provisioned:%d fails:%u badframes:%u\n",
      nvm.getBytesLength("key") == 32, nvm.getBytesLength("pair") == 32,
      nvm.getBytesLength("mh") == 32, nvm.getBytesLength("rh") == 32,
      (int)(nvm.getString("ap", "").length() >= 8), (int)provisioned, (unsigned)loginFails, (unsigned)badFrames);
    uint8_t k[32];
    if (nvm.getBytes("key", k, 32) == 32) {
      uint8_t h[32]; sha256(k, 32, h);
      Serial.printf("key fingerprint (sha256 of 32 raw bytes, first 8 hex): %02x%02x%02x%02x\n", h[0], h[1], h[2], h[3]);
      wipe(k, 32);
    }
    nvm.end();
  } else if (!strcmp(cmd, "setkey") || !strcmp(cmd, "setpair")) {
    if (!a1 || !hexIn(a1, 32, tmp)) { Serial.println("ERR need exactly 64 hex chars"); return; }
    bool isKey = !strcmp(cmd, "setkey");
    nvm.begin("nas-sec", false);
    nvm.putBytes(isKey ? "key" : "pair", tmp, 32);
    nvm.end();
    if (!isKey) { memcpy(pairKey, tmp, 32); pairLoaded = true; }
    else { uint8_t h[32]; sha256(tmp, 32, h); Serial.printf("fingerprint: %02x%02x%02x%02x\n", h[0], h[1], h[2], h[3]); }
    wipe(tmp, 32);
    Serial.println("OK");
  } else if (!strcmp(cmd, "setmaint") || !strcmp(cmd, "setreset")) {
    if (!a1 || !a2 || strlen(a1) > 24 || strlen(a2) < 8 || strlen(a2) > 64) { Serial.println("ERR user<=24, pass 8-64"); return; }
    credStore(!strcmp(cmd, "setmaint") ? 'm' : 'r', a1, a2);
    Serial.println("OK");
  } else if (!strcmp(cmd, "setap")) {
    if (!a1 || strlen(a1) < 8 || strlen(a1) > 63) { Serial.println("ERR 8-63 chars"); return; }
    nvm.begin("nas-sec", false); nvm.putString("ap", a1); nvm.end();
    Serial.println("OK");
  } else if (!strcmp(cmd, "commit")) {
    if (state != ST_PROVISION) { Serial.println("ERR only in provisioning"); return; }
    if (!provisionComplete()) { Serial.println("ERR missing items, run: status"); return; }
    nvm.begin("nas-sec", false); nvm.putBool("prov", true); nvm.end();
    Serial.println("OK rebooting"); delay(300); ESP.restart();
  } else if (!strcmp(cmd, "factory")) {
    if (!a1 || strcmp(a1, "YES")) { Serial.println("ERR type: factory YES"); return; }
    nvm.begin("nas-sec", false); nvm.clear(); nvm.end();
    Serial.println("ERASED rebooting"); delay(300); ESP.restart();
  } else {
    Serial.println("ERR unknown (help)");
  }
}
void consoleTick() {
  if (state != ST_PROVISION && state != ST_MAINT_ACTIVE) {
    while (Serial.available()) Serial.read();
    conLen = 0;
    return;
  }
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\r') continue;
    if (c == '\n') { conBuf[conLen] = 0; if (conLen) consoleExec(conBuf); conLen = 0; }
    else if (conLen < sizeof(conBuf) - 1) conBuf[conLen++] = c;
  }
}

static const char* resetReasonName(esp_reset_reason_t r) {
  switch (r) {
    case ESP_RST_POWERON:  return "POWERON";
    case ESP_RST_EXT:      return "EN pin";
    case ESP_RST_SW:       return "SOFTWARE";
    case ESP_RST_PANIC:    return "CRASH (panic)";
    case ESP_RST_INT_WDT:  return "INT WATCHDOG";
    case ESP_RST_TASK_WDT: return "TASK WATCHDOG";
    case ESP_RST_WDT:      return "WATCHDOG";
    case ESP_RST_BROWNOUT: return "BROWNOUT";
    case ESP_RST_DEEPSLEEP:return "DEEPSLEEP";
    default:               return "OTHER";
  }
}

// =====================================================================
// §20 SETUP & LOOP
// =====================================================================
void setup() {
  relaysOffAll();
  Serial.begin(115200);
  Serial.printf("\n[ESP] Latchkey firmware %s, reset reason: %s\n", FW_VERSION, resetReasonName(esp_reset_reason()));
  Serial.printf("[ESP] relayActiveHigh=%d link=%d luks=%d integration=%d power=%d graceMs=%lu cutDelayMs=%lu maintCutMs=%lu\n",
                (int)RELAY_ACTIVE_HIGH, (int)PI_LINK_REQUIRED, (int)LUKS_ENFORCED, (int)INTEGRATION_TEST_MODE, (int)POWER_SENSE_ENABLED,
                (unsigned long)PANIC_GRACE_MS, (unsigned long)PANIC_CUT_DELAY_MS, (unsigned long)MAINT_CUT_DELAY_MS);
  digitalWrite(BUZZER_PIN, HIGH);
  pinMode(BUZZER_PIN, OUTPUT);
  pinMode(TAMPER_PIN, INPUT_PULLUP);
  pinMode(LDR_PIN, INPUT);
  pinMode(PIR_PIN, INPUT);
  pinMode(BTN_PIN, INPUT_PULLUP);
#if POWER_SENSE_ENABLED
  analogSetPinAttenuation(VBAT_SENSE_PIN, ADC_11db);
  analogSetPinAttenuation(VAC_SENSE_PIN, ADC_11db);
#if CHG_USE_ADC
  analogSetPinAttenuation(CHG_STAT_PIN, ADC_11db);
#endif
  #if CHG_USE_PULLUP
    pinMode(CHG_STAT_PIN, INPUT_PULLUP);
  #else
    pinMode(CHG_STAT_PIN, INPUT);
  #endif
#endif
  buzzerSilent();

  Serial2.setRxBufferSize(512);
  Serial2.begin(115200, SERIAL_8N1, UART_RX_PIN, UART_TX_PIN);

  lcdsInit();
  ledsInit();
  { uint8_t b[8]; randBytes(b, 8); hexOut(b, 8, statBid); }
  nvmLoad();

  portalRoutesInit();
  if (loginFails >= LOGIN_MAX_FAILS) loginBlockUntil = millis() + cooldownFor(loginFails);

  if (!provisioned) {
    gotoState(ST_PROVISION);
    Serial.println("UNPROVISIONED: type 'help'");
  } else if (panicLatched) {
    gotoState(ST_LOCKED_OUT);
    buzzerSetPeriod(BEEP_TAMPER_MS);
  } else {
    gotoState(ST_SELF_CHECK);
  }
}

void loop() {
  uint32_t now = millis();
  checkSensorsAndPanicIfArmed(now);
  now = millis();                     // the check may have changed state (flash write takes a few ms)
  handleStateTransitions(now);
  buttonTask(now);
  uartTick(now);
  consoleTick();
  buzzerTick();
  powerTick(now);
  ledTick(now);
  portalTick();
  renderLcdScreens(millis());
}
