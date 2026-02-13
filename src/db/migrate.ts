import { drizzle } from "drizzle-orm/postgres-js";
import { migrate } from "drizzle-orm/postgres-js/migrator";
import postgres from "postgres";
import config from "@/config";

const runMigrations = async () => {
	const connection = postgres(config.POSTGRES_URL, { max: 1 });
	const db = drizzle(connection);

	console.log("Running migrations...");
	await migrate(db, { migrationsFolder: "./migrations" });
	console.log("Migrations completed");

	await connection.end();
};

runMigrations().catch((error) => {
	console.error("Migration failed:", error);
	process.exit(1);
});
