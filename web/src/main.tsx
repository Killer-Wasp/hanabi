import React from 'react';
import ReactDOM from 'react-dom/client';
import { MantineProvider } from '@mantine/core';
import '@mantine/core/styles.css';
import { hanabiTheme } from './theme';
import App from './App';
import './styles.css';

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <MantineProvider theme={hanabiTheme} defaultColorScheme="light">
      <App />
    </MantineProvider>
  </React.StrictMode>,
);
