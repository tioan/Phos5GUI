import { useEffect, useRef, useState } from 'react';
import './styles/globals.css';
import { BootSequence } from './components/matrix/BootSequence';
import { MainLayoutShell } from './components/layout/MainLayoutShell';
import { MatrixRain } from './components/matrix/MatrixRain';
import { CrtOverlay } from './components/matrix/CrtOverlay';
import { WizardProvider } from './hooks/WizardProvider';
import { SettingsProvider } from './hooks/useSettings';
import { TerminalLogProvider } from './hooks/useTerminalLog';
import { useWizard } from './hooks/useWizard';

/**
 * Starts device detection while the splash screen runs, so it does not wait for
 * a key press or for the splash to end. The wizard state outlives the splash
 * (the providers stay mounted), and the shell's own auto-connect then sees a
 * detection under way or finished and does not start a second one.
 */
function DetectDuringSplash() {
  const wizard = useWizard();
  const started = useRef(false);
  useEffect(() => {
    if (started.current || wizard.isLoading) return;
    if (wizard.context.port !== null || wizard.context.errorMessage) return;
    started.current = true;
    wizard.detect();
  }, [wizard.detect, wizard.isLoading, wizard.context.port, wizard.context.errorMessage]);
  return null;
}

function App() {
  const [booted, setBooted] = useState(false);

  return (
    <>
      <MatrixRain rainState={booted ? 'idle' : 'scanning'} />
      <WizardProvider>
        <SettingsProvider>
          <TerminalLogProvider>
            {booted ? (
              <MainLayoutShell />
            ) : (
              <>
                <DetectDuringSplash />
                <BootSequence onComplete={() => setBooted(true)} />
              </>
            )}
          </TerminalLogProvider>
        </SettingsProvider>
      </WizardProvider>
      <CrtOverlay />
    </>
  );
}

export default App;
