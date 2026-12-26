import express from 'express';
import { handleProxyRequest } from './src/proxy/handler.ts';

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use((req, res) => {
  void handleProxyRequest(req, res);
});

app.listen(PORT, HOST, () => {
  console.log(`GhostMail reverse proxy listening on http://${HOST}:${PORT}`);
});
