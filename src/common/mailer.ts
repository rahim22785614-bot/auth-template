/**
 * Mailer interface. The template ships with a console mailer so it runs
 * with no email setup; plug in Nodemailer (saraha already has a mail
 * service) by implementing this interface and passing it to createApp().
 */
export interface Mailer {
  sendOtp(email: string, code: string): Promise<void>;
  sendPasswordReset(email: string, resetToken: string): Promise<void>;
}

export class ConsoleMailer implements Mailer {
  async sendOtp(email: string, code: string): Promise<void> {
    // eslint-disable-next-line no-console
    console.log(`[mailer] OTP for ${email}: ${code} (valid 10 min)`);
  }

  async sendPasswordReset(email: string, resetToken: string): Promise<void> {
    // eslint-disable-next-line no-console
    console.log(`[mailer] Password reset for ${email}: token=${resetToken} (valid 30 min)`);
  }
}
