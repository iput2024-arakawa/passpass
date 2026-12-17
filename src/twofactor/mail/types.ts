export interface MailCodeQuery {
  account: string;
  sender: string;
  subjectContains?: string | null;
  receivedAfter: Date;
  codeRegex: string;
  excludeMessageIds: string[];
}

export interface MailCodeResult {
  code: string;
  messageId: string;
}

export interface MailReader {
  findCode(q: MailCodeQuery): Promise<MailCodeResult | null>;
}
