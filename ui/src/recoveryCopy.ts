/** Recovery Kit and key rotation wording. Strings only. */

export const KEYS_UNCHANGED_NOTE =
  "The vault keys do not change. An older copy of the vault files, together with an old kit and its secret, still holds the same keys until the keys are rotated.";

export const KIT_IMPORT_EXISTING_HINT =
  "Forgot the master passphrase? The Recovery Kit plus its secret sets a new passphrase for this vault. The old passphrase is not needed. The recovery secret is not the new passphrase. Only this vault's current kit is accepted.";

export const KIT_SECTION_HINT =
  "Aegis generates a 256-bit recovery secret — you do not choose it. Download the Recovery Kit file and store the secret somewhere else. A new kit replaces the previous one for this vault. This is not a .aegis backup.";

export const CONFIRM_GENERATE = `Generate a new Recovery Kit and recovery secret? This vault will stop accepting any previous kit and secret. The new secret is shown once. Store the kit file and the secret separately.\n\n${KEYS_UNCHANGED_NOTE}`;

export const CONFIRM_REVOKE = `Revoke the Recovery Kit? This vault will stop accepting the kit and secret. Only the master passphrase unlocks it until a new kit is generated.\n\n${KEYS_UNCHANGED_NOTE}`;

export const ROTATE_OFFER = `${KEYS_UNCHANGED_NOTE} Rotating gives this vault new keys, and copies made before the rotation keep the old ones.`;

export const ROTATE_OFFER_BUTTON = "Go to key rotation";

export const KIT_AFTER_ROTATION =
  "Kit files from before the rotation are no longer accepted. Keep the newly downloaded one.";

export const KIT_AFTER_ROTATION_FAILED =
  "The keys were rotated but the new kit file was not downloaded. Use the Recovery Kit section to download or generate one.";
