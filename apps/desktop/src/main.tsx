import React from 'react';
import ReactDOM from 'react-dom/client';
import { IconContext } from '@phosphor-icons/react';
import '@fontsource-variable/geist';
import '@fontsource-variable/geist-mono';
import App from './App';
import './styles.css';
import './workbench.css';
import './terminal.css';
import './integration.css';
import './hacker.css';
import './review.css';
import './result.css';
import './dashboard.css';
import './polish.css';
import './motion.css';
import './boot.css';
import './tty.css';
import './refine.css';
// Ícones Phosphor com um só peso; decorativos ficam fora da árvore de acessibilidade (os
// botões que só têm ícone recebem aria-label próprio).
const iconDefaults = { weight: 'regular', 'aria-hidden': true } as const;

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <IconContext.Provider value={iconDefaults}>
      <App />
    </IconContext.Provider>
  </React.StrictMode>,
);
