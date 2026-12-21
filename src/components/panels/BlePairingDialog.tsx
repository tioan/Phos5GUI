import { useCallback, useEffect, useRef, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';

type LinkKind = 'usb' | 'ble' | 'wifi';
type BlePairing = 'required' | 'not_required' | 'unknown';
type PairingAction = 'on' | 'set_pin' | 'off' | 'forget_all';

/** Mirrors `pm5::ble_pairing::BleStatus` on the Rust side. Never holds the PIN. */
interface BleStatus {
  pairing: BlePairing;
  factory_pin: boolean | null;
  bonded_count: number | null;
  enabled: boolean | null;
  link: LinkKind;
}

/** Mirrors `pm5::ble_pairing::ChangeResult`. */
interface ChangeResult {
  status: BleStatus | null;
  reread_error: string | null;
}

export interface BlePairingDialogProps {
  port: string;
  onClose: () => void;
}

const LINK_TEXT: Record<LinkKind, string> = { usb: 'USB', ble: 'Bluetooth LE', wifi: 'Wi-Fi' };
const PAIRING_TEXT: Record<BlePairing, string> = {
  required: 'Required (link encrypted)',
  not_required: 'Not required (anyone in range can connect)',
  unknown: 'Unknown',
};

function errorText(err: unknown): string {
  if (typeof err === 'string') return err;
  if (err instanceof Error) return err.message;
  return JSON.stringify(err);
}

const fieldStyle = {
  background: 'var(--bg-void)',
  color: 'var(--green-bright)',
  border: '1px solid var(--green-dim)',
  fontFamily: 'var(--font-mono)',
  fontSize: '13px',
  padding: '4px 8px',
  width: '100%',
  boxSizing: 'border-box' as const,
};

const buttonStyle = (disabled: boolean) => ({
  background: 'var(--bg-void)',
  color: 'var(--green-bright)',
  border: '1px solid var(--green-dim)',
  fontFamily: 'var(--font-mono)',
  fontSize: '12px',
  padding: '4px 10px',
  cursor: disabled ? 'not-allowed' : 'pointer',
  opacity: disabled ? 0.6 : 1,
});

const PIN_RE = /^[0-9]{6}$/;

/**
 * BLE pairing of the BWM: show the state, turn pairing on with a PIN, change
 * the PIN, turn it off, forget bonded devices.
 *
 * The rules per link are enforced in the backend (`ble_pairing::check_allowed`);
 * the dialog only mirrors them so the user sees why a button is off. The PIN is
 * held in component state until it has been sent and is cleared then.
 */
export function BlePairingDialog({ port, onClose }: BlePairingDialogProps) {
  const [status, setStatus] = useState<BleStatus | null>(null);
  const [pin, setPin] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const pinRef = useRef<HTMLInputElement>(null);

  const refresh = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      setStatus(await invoke<BleStatus>('bwm_ble_status', { port }));
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }, [port]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    pinRef.current?.focus();
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [busy, onClose]);

  const isBle = status?.link === 'ble';
  const paired = status?.pairing === 'required';
  // Same rules as the backend: no PIN over an unencrypted BLE link; off and
  // forget over a paired BLE link only with the user's confirmation.
  const pinLocked = isBle && !paired;
  const needsConfirm = isBle && paired;
  const pinValid = PIN_RE.test(pin) && pin !== '123456';
  const canPin = !busy && status !== null && !pinLocked && pinValid;
  const canOff = !busy && status !== null && paired && (!needsConfirm || confirmed);
  const canForget = !busy && status !== null && (!needsConfirm || confirmed);

  const change = async (action: PairingAction) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const result = await invoke<ChangeResult>('bwm_ble_pairing_change', {
        port,
        action,
        pin: action === 'on' || action === 'set_pin' ? pin : null,
        confirmed,
      });
      // The PIN has done its job; do not keep it around.
      setPin('');
      setConfirmed(false);
      if (result.status) setStatus(result.status);
      const repair =
        action === 'off'
          ? 'Pairing is off. Devices can connect without a PIN now.'
          : 'Devices paired before have to forget the BWM and pair again with the new PIN (on macOS: System Settings, Bluetooth, the BWM, Forget This Device).';
      setNotice(
        result.reread_error
          ? `${repair} The new state could not be read back (${result.reread_error}); over Bluetooth LE the link drops when pairing is switched. Reconnect and press REFRESH.`
          : repair,
      );
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const pinHint =
    pin.length === 0
      ? null
      : !PIN_RE.test(pin)
        ? 'The PIN must be exactly 6 digits.'
        : pin === '123456'
          ? '123456 is the factory PIN. Choose another one.'
          : null;

  return (
    <div
      style={{
        position: 'fixed',
        inset: 0,
        background: 'rgba(0,0,0,0.7)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        zIndex: 100,
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="ble-pairing-title"
        style={{
          fontFamily: 'var(--font-mono)',
          fontSize: '13px',
          color: 'var(--green-bright)',
          background: 'var(--bg-panel)',
          border: '1px solid var(--green-dim)',
          boxShadow: '0 0 6px rgba(0,255,65,0.15)',
          padding: '12px 16px',
          width: 'min(500px, 92vw)',
          display: 'grid',
          gap: '10px',
        }}
      >
        <div id="ble-pairing-title" style={{ fontSize: '11px', letterSpacing: '2px', fontWeight: 600 }}>
          BLE PAIRING
        </div>
        <div style={{ color: 'var(--green-dim)', fontSize: '12px' }}>
          Link: {status ? LINK_TEXT[status.link] : '...'} · {port}
        </div>

        {status && (
          <div
            style={{ display: 'grid', gridTemplateColumns: 'auto 1fr', gap: '4px 12px', fontSize: '12px' }}
            aria-live="polite"
          >
            <span style={{ color: 'var(--green-dim)' }}>BLE</span>
            <span>{status.enabled === null ? '-' : status.enabled ? 'On' : 'Off'}</span>
            <span style={{ color: 'var(--green-dim)' }}>PAIRING</span>
            <span style={{ color: paired ? 'var(--green-bright)' : 'var(--amber)' }}>
              {PAIRING_TEXT[status.pairing]}
            </span>
            <span style={{ color: 'var(--green-dim)' }}>PIN</span>
            <span style={{ color: status.factory_pin ? 'var(--amber)' : undefined }}>
              {status.factory_pin === null ? '-' : status.factory_pin ? 'Factory PIN 123456, change it' : 'Own PIN set'}
            </span>
            <span style={{ color: 'var(--green-dim)' }}>BONDED</span>
            <span>{status.bonded_count ?? '-'}</span>
          </div>
        )}

        {pinLocked && (
          <div
            role="alert"
            style={{ color: 'var(--amber)', border: '1px solid var(--amber)', padding: '6px 8px', fontSize: '12px' }}
          >
            [!] This Bluetooth LE link is not encrypted (the BWM does not require pairing
            {status?.pairing === 'unknown' ? ', or its state could not be read' : ''}). A PIN sent over it could be read
            by anyone nearby, so setting one is locked here. Connect the Proxmark5 with USB or over Wi-Fi (tcp:) to turn
            pairing on.
          </div>
        )}
        {needsConfirm && (
          <div style={{ color: 'var(--amber)', fontSize: '12px' }}>
            Over Bluetooth LE a PIN change keeps this link, but this Mac has to pair again with the new PIN next time.
            Turning pairing off leaves the link unencrypted and drops it; forgetting the bonds removes this Mac too.
            <label style={{ display: 'flex', gap: '6px', marginTop: '6px', alignItems: 'center' }}>
              <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
              I understand, allow TURN OFF and FORGET over Bluetooth LE
            </label>
          </div>
        )}

        <label style={{ display: 'grid', gap: '2px' }}>
          <span style={{ color: 'var(--green-dim)', fontSize: '11px' }}>NEW PIN (6 digits)</span>
          <input
            ref={pinRef}
            type="password"
            inputMode="numeric"
            pattern="[0-9]{6}"
            value={pin}
            maxLength={6}
            autoComplete="off"
            spellCheck={false}
            disabled={pinLocked}
            aria-describedby={pinHint ? 'ble-pin-hint' : undefined}
            onChange={(e) => setPin(e.target.value.replace(/[^0-9]/g, ''))}
            style={fieldStyle}
          />
          {pinHint && (
            <span id="ble-pin-hint" style={{ color: 'var(--amber)', fontSize: '11px' }}>
              {pinHint}
            </span>
          )}
        </label>

        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
          {paired ? (
            <button type="button" onClick={() => void change('set_pin')} disabled={!canPin} style={buttonStyle(!canPin)}>
              CHANGE PIN
            </button>
          ) : (
            <button type="button" onClick={() => void change('on')} disabled={!canPin} style={buttonStyle(!canPin)}>
              TURN ON WITH PIN
            </button>
          )}
          <button type="button" onClick={() => void change('off')} disabled={!canOff} style={buttonStyle(!canOff)}>
            TURN OFF
          </button>
          <button
            type="button"
            onClick={() => void change('forget_all')}
            disabled={!canForget}
            style={buttonStyle(!canForget)}
          >
            FORGET ALL BONDS
          </button>
          <button type="button" onClick={() => void refresh()} disabled={busy} style={buttonStyle(busy)}>
            {busy ? 'WORKING...' : 'REFRESH'}
          </button>
          <button type="button" onClick={onClose} disabled={busy} style={buttonStyle(busy)}>
            CLOSE
          </button>
        </div>

        {error && (
          <div
            role="alert"
            style={{ color: 'var(--amber)', border: '1px solid var(--amber)', padding: '6px 8px', fontSize: '12px' }}
          >
            [!] {error}
          </div>
        )}
        {notice && (
          <div style={{ color: 'var(--green-bright)', fontSize: '12px' }} aria-live="polite">
            {notice}
          </div>
        )}
      </div>
    </div>
  );
}
