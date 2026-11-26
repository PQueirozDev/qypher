import { useEffect, useState } from 'react';
import { api, native } from './api';
import { listen } from './bridge';

/**
 * Versão nova já baixada e verificada em segundo plano pelo app. Ela é instalada ao
 * fechar o Qypher ou pelo botão na barra de status; nunca no meio de uma análise.
 */
export function useUpdate() {
  const [version, setVersion] = useState<string | null>(null);
  const [installing, setInstalling] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    if (!native) return;
    let active = true;
    let stop: (() => void) | undefined;
    // O download pode terminar antes desta tela montar: consulta o estado e escuta o evento.
    api
      .updateStatus()
      .then((ready) => {
        if (active && ready) setVersion(ready);
      })
      .catch(() => undefined);
    listen<string>('update-ready', (event) => setVersion(event.payload)).then(
      (unlisten) => {
        if (active) stop = unlisten;
        else unlisten();
      },
      () => undefined,
    );
    return () => {
      active = false;
      stop?.();
    };
  }, []);
  async function install() {
    setInstalling(true);
    setError('');
    try {
      await api.installUpdate();
    } catch (reason) {
      setError(String(reason).replace(/^(TypeError|Error): /, ''));
      setInstalling(false);
    }
  }
  return { version, installing, error, install };
}
