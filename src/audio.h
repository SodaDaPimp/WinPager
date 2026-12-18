// Square-wave "buzzer" sound and RTTTL ringtones, played without blocking the UI.
#pragma once
#include "common.h"
#include <atomic>

namespace wp {

struct Note {
    int freq = 0; // Hz, 0 = rest
    int ms = 0;
};

enum class Sfx { Nav, Confirm, Back, ScanDone, PayloadDone, Error, Boot, Lock, Unlock };

void AudioConfigure(bool enabled, int volume); // volume 0..100
void PlaySfx(Sfx s);
// Plays notes. wait=true blocks the calling thread (never call that from the UI thread);
// cancel lets a payload stop a long tune.
bool PlayNotes(const std::vector<Note>& notes, bool wait, const std::atomic<bool>* cancel = nullptr);
void AudioStop();

bool ParseRtttl(const std::string& text, std::vector<Note>& notes, std::string* name, std::string* err);
int NotesDurationMs(const std::vector<Note>& notes);
// Accepts a tune name (file ringtones/<name>.rtttl) or a raw RTTTL string.
bool LoadTune(const std::string& nameOrRtttl, std::vector<Note>& notes, std::string* err);
std::vector<std::string> ListRingtones();
fs::path RingtoneDir();
void WriteDefaultRingtones();

// Writes a 16-bit mono WAV of the notes (used for playback and tests).
std::vector<uint8_t> RenderWav(const std::vector<Note>& notes, int volume);

} // namespace wp
