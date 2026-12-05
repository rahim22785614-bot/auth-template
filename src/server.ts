import { createApp } from "./app";
import { config } from "./config";

const app = createApp();

app.listen(config.port, () => {
  // eslint-disable-next-line no-console
  console.log(`Auth template listening on http://localhost:${config.port}`);
  // eslint-disable-next-line no-console
  console.log(`Try: curl http://localhost:${config.port}/health`);
});
