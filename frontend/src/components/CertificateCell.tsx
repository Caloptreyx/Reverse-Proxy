import Badge from '@/elements/data-display/Badge.tsx';
import Stack from '@/elements/layout/Stack.tsx';
import Tooltip from '@/elements/overlays/Tooltip.tsx';
import Text from '@/elements/typography/Text.tsx';
import type { ReverseProxy } from '../api.ts';
import { useExtTranslations } from '../translations.ts';

const MS_PER_DAY = 24 * 60 * 60 * 1000;

export default function CertificateCell({ proxy, warningDays = 14 }: { proxy: ReverseProxy; warningDays?: number }) {
  const { t: tExt } = useExtTranslations();

  const renderExpiry = () => {
    if (proxy.certificateMode === 'http') {
      return null;
    }
    if (!proxy.certificateExpires) {
      return (
        <Text size='xs' c='dimmed'>
          {tExt('pages.server.certificate.none', {})}
        </Text>
      );
    }

    const msRemaining = proxy.certificateExpires.getTime() - Date.now();
    const formattedDate = proxy.certificateExpires.toLocaleDateString();

    if (msRemaining <= 0) {
      return (
        <Tooltip label={tExt('pages.server.certificate.expires', { date: formattedDate })}>
          <Badge color='red' size='xs'>
            {tExt('pages.server.certificate.expired', {})}
          </Badge>
        </Tooltip>
      );
    }

    if (msRemaining <= warningDays * MS_PER_DAY) {
      const days = Math.max(1, Math.ceil(msRemaining / MS_PER_DAY));
      return (
        <Tooltip label={tExt('pages.server.certificate.expires', { date: formattedDate })}>
          <Badge color='yellow' size='xs'>
            {tExt('pages.server.certificate.expiresInDays', { days })}
          </Badge>
        </Tooltip>
      );
    }

    return (
      <Text size='xs' c='dimmed'>
        {tExt('pages.server.certificate.expires', { date: formattedDate })}
      </Text>
    );
  };

  return (
    <Stack gap={2} align='flex-start'>
      <span>{tExt(`pages.server.certificate.${proxy.certificateMode}`, {})}</span>
      {renderExpiry()}
    </Stack>
  );
}
