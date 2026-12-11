import { defineRailway, github, postgres, project, service } from "railway/iac";

const adminEmail = process.env.PANOPTES_ADMIN_EMAIL;
if (!adminEmail) {
  throw new Error("Set PANOPTES_ADMIN_EMAIL before planning or applying Railway infrastructure.");
}

export default defineRailway(() => {
  const database = postgres("postgres");

  const backend = service("backend", {
    source: github("sohamlondhe18/panoptes", { branch: "main", rootDirectory: "backend" }),
    build: {
      builder: "DOCKERFILE",
      dockerfilePath: "backend/Dockerfile",
      watchPatterns: ["backend/**", "ml/**"],
    },
    healthcheck: "/api/v1/health",
    healthcheckTimeout: 300,
    env: {
      APP_ENV: "production",
      DEBUG: "false",
      PORT: "8000",
      DATABASE_URL: database.env.DATABASE_URL,
      JWT_SECRET_KEY: { generator: "${{secret(64)}}", isSealed: true },
      BOOTSTRAP_ADMIN_USERNAME: "admin",
      BOOTSTRAP_ADMIN_EMAIL: adminEmail,
      BOOTSTRAP_ADMIN_PASSWORD: { generator: "${{secret(32)}}", isSealed: false },
      CORS_ORIGINS: "",
      PUBLIC_REGISTRATION_ENABLED: "false",
      BERT_ENABLED: "false",
      PROMPT_GUARD_ENABLED: "false",
      SECURITY_LLM_ENABLED: "false",
      TARGET_LLM_PROVIDER: "mock",
      REDIS_ENABLED: "false",
    },
  });

  const frontend = service("frontend", {
    source: github("sohamlondhe18/panoptes", { branch: "main", rootDirectory: "frontend" }),
    build: {
      builder: "DOCKERFILE",
      dockerfilePath: "frontend/Dockerfile",
      watchPatterns: ["frontend/**"],
    },
    healthcheck: "/login",
    healthcheckTimeout: 300,
    env: {
      PORT: "8080",
      BACKEND_UPSTREAM: "http://backend.railway.internal:8000",
    },
  });

  return project("Panoptes", { resources: [database, backend, frontend] });
});
