export abstract class AppError extends Error {
	abstract readonly userMessage: string;
}
