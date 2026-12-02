-- Finds a row's context: the earlier rows without a bank reference that the phone could take for it
-- (spec/outbox.md, section 2). The last column is the amount in one form, "10.50" and "10.5" alike;
-- a query uses the index only when it writes the same expression.
CREATE INDEX transactions_context_idx ON transactions(
    source_account_key, booking_date, credit_debit, currency,
    ltrim(CASE WHEN instr(amount_text, '.') > 0 THEN rtrim(rtrim(amount_text, '0'), '.') ELSE amount_text END, '0')
);
