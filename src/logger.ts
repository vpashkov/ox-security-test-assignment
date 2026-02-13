import pino from "pino";

export type Logger = pino.Logger<string>;

export const createLogger = (): Logger => pino();
