export const SCANNER_LABEL: Record<string, string> = {
  username: 'Social media',
  harvest: 'OSINT harvest',
  metadata: 'File metadata',
  echo: 'Pipeline test',
};

export const TARGET_PLACEHOLDER: Record<string, string> = {
  username: 'your_username',
  domain: 'example.com',
  email: 'you@example.com',
};

export const REQUEST_STATUS_LABEL: Record<string, string> = {
  pending: 'Pending',
  needs_info: 'Needs info',
  sent: 'Sent',
  awaiting_confirmation: 'Awaiting confirmation',
  completed: 'Removed',
  rejected: 'Rejected',
  manual: 'Your action needed',
  dry_run: 'Dry run',
  failed: 'Failed',
};
