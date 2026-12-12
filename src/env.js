import dotenv from "dotenv";
import fs from "node:fs";
import path from "node:path";
import { appHome } from "./paths.js";

const envPath = path.join(appHome, ".env");
if (fs.existsSync(envPath)) {
  dotenv.config({ path: envPath });
} else {
  dotenv.config();
}
