import { useCallback, useEffect, useRef, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { useWizard } from '../../hooks/useWizard';

type LinkKind = 'usb' | 'ble' | 'wifi';
/** Mirrors `pm5::wifi::BlePairing` on the Rust side. */
type BlePairing = 'required' | 'not_required' | 'unknown';
type WifiStateName =
  | 'off'
  | 'connecting'
  | 'associated'
  | 'connected'
  | 'reconnecting'
  | 'task_stopped'
  | 'not_connected';

/** Mirrors `pm5::wifi::WifiReport` on the Rust side. */
export interface WifiReport {
  state: WifiStateName;
  ip: string | null;
  tcp_port: string | null;
  link: LinkKind;
}

export interface WifiSetupDialogProps {
  port: string;
  onClose: () => void;
}

const STATE_TEXT: Record<WifiStateName, string> = {
  off: 'Off (BLE only)',
  connecting: 'Connecting...',
  associated: 'Joined, waiting for an IP address',
  connected: 'Connected',
  reconnecting: 'Reconnecting...',
  task_stopped: 'Connect task stopped',
  not_connected: 'Not connected',
};

const LINK_TEXT: Record<LinkKind, string> = { usb: 'USB', ble: 'Bluetooth LE', wifi: 'Wi-Fi' };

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

/**
 * Set up the BWM's Wi-Fi from the GUI: `pm5 bwm wifi on --ssid/--pwd`,
 * `status` and `off` over the active link, then offer to reconnect over the BWM's
 * `tcp:<ip>:<port>` address.
 *
 * The password is held in component state only while the dialog is open and is
 * cleared as soon as it has been sent. The backend sends it to a one-shot client
 * that runs with `--incognito`, so neither the GUI nor the client writes it to a
 * log or history file.
 */
export function WifiSetupDialog({ port, onClose }: WifiSetupDialogProps) {
  const wizard = useWizard();
  const [link, setLink] = useState<LinkKind | null>(null);
  const [ssid, setSsid] = useState('');
  const [pwd, setPwd] = useState('');
  // Only asked on a BLE link. `null` while the question is open.
  const [pairing, setPairing] = useState<BlePairing | null>(null);
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<WifiReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const ssidRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    let cancelled = false;
    invoke<LinkKind>('bwm_wifi_link', { port })
      .then((kind) => {
        if (!cancelled) setLink(kind);
      })
      .catch((err) => {
        if (!cancelled) setError(errorText(err));
      });
    return () => {
      cancelled = true;
    };
  }, [port]);

  useEffect(() => {
    if (link !== 'ble') return;
    let cancelled = false;
    // An unanswered or failed question counts as "unknown": warn.
    invoke<BlePairing>('bwm_ble_pairing', { port })
      .then((state) => {
        if (!cancelled) setPairing(state);
      })
      .catch(() => {
        if (!cancelled) setPairing('unknown');
      });
    return () => {
      cancelled = true;
    };
  }, [link, port]);

  useEffect(() => {
    ssidRef.current?.focus();
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [busy, onClose]);

  const run = useCallback(async (action: () => Promise<WifiReport>) => {
    setBusy(true);
    setError(null);
    try {
      setReport(await action());
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }, []);

  const isBle = link === 'ble';
  const isWifi = link === 'wifi';
  // A BLE link is only safe for the password when the BWM requires pairing.
  const bleChecking = isBle && pairing === null;
  const bleOpen = isBle && pairing !== null && pairing !== 'required';
  // No override: over an unencrypted BLE link the password is never sent
  // (security policy). The backend enforces the same rule.
  const setupLocked = bleChecking || bleOpen;
  const canStart = !busy && link !== null && !setupLocked && ssid.length > 0;

  const start = () =>
    run(async () => {
      const result = await invoke<WifiReport>('bwm_wifi_start', {
        port,
        ssid,
        pwd,
      });
      // The password has done its job; do not keep it around.
      setPwd('');
      return result;
    });

  const switchLink = async () => {
    if (!report?.tcp_port) return;
    setBusy(true);
    setError(null);
    try {
      await invoke('bwm_wifi_adopt_port', { tcpPort: report.tcp_port });
      await wizard.disconnect();
      wizard.detect();
      onClose();
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  };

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
        aria-labelledby="wifi-setup-title"
        style={{
          fontFamily: 'var(--font-mono)',
          fontSize: '13px',
          color: 'var(--green-bright)',
          background: 'var(--bg-panel)',
          border: '1px solid var(--green-dim)',
          boxShadow: '0 0 6px rgba(0,255,65,0.15)',
          padding: '12px 16px',
          width: 'min(480px, 92vw)',
          display: 'grid',
          gap: '10px',
        }}
      >
        <div id="wifi-setup-title" style={{ fontSize: '11px', letterSpacing: '2px', fontWeight: 600 }}>
          WI-FI SETUP
        </div>
        <div style={{ color: 'var(--green-dim)', fontSize: '12px' }}>
          Link: {link ? LINK_TEXT[link] : '...'} · {port}
        </div>

        {bleChecking && (
          <div style={{ color: 'var(--green-dim)', fontSize: '12px' }} aria-live="polite">
            Checking whether the BWM requires BLE pairing...
          </div>
        )}
        {isBle && pairing === 'required' && (
          <div style={{ color: 'var(--green-dim)', fontSize: '12px' }}>
            The BWM requires pairing on its BLE link.
          </div>
        )}
        {bleOpen && (
          <div
            role="alert"
            style={{ color: 'var(--amber)', border: '1px solid var(--amber)', padding: '6px 8px', fontSize: '12px' }}
          >
            [!] Wi-Fi setup is locked over this link. The BWM does not require pairing
            {pairing === 'unknown' ? ' (or it could not be read)' : ''}, so the Bluetooth LE link is not encrypted and
            the Wi-Fi password would cross it in clear. Connect the Proxmark5 with USB or over Wi-Fi (tcp:), or turn
            pairing on first (BLE PAIRING in the BWM panel, or <code>pm5 bwm ble pairing --on -k &lt;pin&gt;</code>)
            and reconnect. STATUS still works.
          </div>
        )}
        {isWifi && (
          <div style={{ color: 'var(--amber)', fontSize: '12px' }}>
            Connected over Wi-Fi already. Stopping Wi-Fi from here ends this connection; reconnect over USB or BLE
            afterwards.
          </div>
        )}

        <label style={{ display: 'grid', gap: '2px' }}>
          <span style={{ color: 'var(--green-dim)', fontSize: '11px' }}>SSID</span>
          <input
            ref={ssidRef}
            type="text"
            value={ssid}
            maxLength={32}
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => setSsid(e.target.value)}
            disabled={setupLocked}
            style={fieldStyle}
          />
        </label>
        <label style={{ display: 'grid', gap: '2px' }}>
          <span style={{ color: 'var(--green-dim)', fontSize: '11px' }}>PASSWORD (empty for an open network)</span>
          <input
            type="password"
            value={pwd}
            maxLength={63}
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => setPwd(e.target.value)}
            disabled={setupLocked}
            style={fieldStyle}
          />
        </label>

        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
          <button type="button" onClick={() => void start()} disabled={!canStart} style={buttonStyle(!canStart)}>
            {busy ? 'WORKING (UP TO ~60 S)...' : 'CONNECT'}
          </button>
          <button
            type="button"
            onClick={() => void run(() => invoke<WifiReport>('bwm_wifi_status', { port }))}
            disabled={busy}
            style={buttonStyle(busy)}
          >
            STATUS
          </button>
          <button
            type="button"
            onClick={() => void run(() => invoke<WifiReport>('bwm_wifi_stop', { port }))}
            disabled={busy}
            style={buttonStyle(busy)}
          >
            STOP WI-FI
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

        {report && (
          <div style={{ display: 'grid', gap: '6px' }} aria-live="polite">
            <div style={{ display: 'grid', gridTemplateColumns: 'auto 1fr', gap: '4px 12px', fontSize: '12px' }}>
              <span style={{ color: 'var(--green-dim)' }}>STATE</span>
              <span>{STATE_TEXT[report.state]}</span>
              <span style={{ color: 'var(--green-dim)' }}>IP</span>
              <span>{report.ip ?? '-'}</span>
            </div>
            {report.tcp_port && report.link !== 'wifi' && (
              <div style={{ display: 'grid', gap: '4px' }}>
                <span style={{ fontSize: '12px' }}>
                  Reconnect over Wi-Fi as <code>{report.tcp_port}</code>?
                </span>
                <span style={{ color: 'var(--green-dim)', fontSize: '11px' }}>
                  Valid until the GUI exits. To keep it, add the address to ~/.config/phos5gui/tcp-ports.
                </span>
                <div>
                  <button
                    type="button"
                    onClick={() => void switchLink()}
                    disabled={busy}
                    style={buttonStyle(busy)}
                  >
                    SWITCH TO {report.tcp_port}
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
