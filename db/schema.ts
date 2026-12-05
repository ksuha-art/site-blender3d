import { pgTable, serial, text, jsonb, timestamp, index } from "drizzle-orm/pg-core";

// Усі записи сайту (учні, курси, уроки, групи, розклад, ресурси, прогрес).
// tbl — назва «таблиці» застосунку, data — сам запис.
export const records = pgTable(
  "records",
  {
    pk: serial().primaryKey(),
    tbl: text().notNull(),
    data: jsonb().notNull().$type<Record<string, any>>(),
  },
  (t) => [index("records_tbl_idx").on(t.tbl)],
);

// Сесії входу: у cookie лежить випадковий токен, тут — лише його хеш.
export const sessions = pgTable("sessions", {
  tokenHash: text("token_hash").primaryKey(),
  profileId: text("profile_id").notNull(),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
});
