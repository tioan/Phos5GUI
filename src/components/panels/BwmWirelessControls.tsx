import { useState } from 'react';
import { BlePairingDialog } from './BlePairingDialog';
import { WifiSetupDialog } from './WifiSetupDialog';

// Wi-Fi setup and BLE pairing for the BWM, macOS and Linux only. BwmPanel
// loads this module lazily behind `__WIRELESS__`, so a Windows build
// (`TAURI_ENV_PLATFORM=windows`, see vite.config.ts) contains none of it.

const buttonStyle = (enabled: boolean) => ({
  background: 'var(--bg-void)',
  color: 'var(--green-bright)',
  border: '1px solid var(--green-dim)',
  fontFamily: 'var(--font-mono)',
  fontSize: '12px',
  padding: '4px 10px',
  cursor: enabled ? 'pointer' : 'not-allowed',
  opacity: enabled ? 1 : 0.6,
});

export interface BwmWirelessControlsProps {
  port: string;
}

export default function BwmWirelessControls({ port }: BwmWirelessControlsProps) {
  const [wifiOpen, setWifiOpen] = useState<boolean>(false);
  const [pairingOpen, setPairingOpen] = useState<boolean>(false);

  return (
    <>
      <button
        type="button"
        onClick={() => setWifiOpen(true)}
        disabled={!port}
        style={buttonStyle(!!port)}
      >
        WI-FI SETUP
      </button>
      <button
        type="button"
        onClick={() => setPairingOpen(true)}
        disabled={!port}
        style={buttonStyle(!!port)}
      >
        BLE PAIRING
      </button>
      {/* Both dialogs are position: fixed overlays, so they can live here. */}
      {wifiOpen && <WifiSetupDialog port={port} onClose={() => setWifiOpen(false)} />}
      {pairingOpen && <BlePairingDialog port={port} onClose={() => setPairingOpen(false)} />}
    </>
  );
}
