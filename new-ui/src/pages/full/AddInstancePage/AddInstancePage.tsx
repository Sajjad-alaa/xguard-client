import './style.scss';

import { useLoaderData, useNavigate, useSearch } from '@tanstack/react-router';
import { error } from '@tauri-apps/plugin-log';
import { Fragment, useEffect, useMemo, useState } from 'react';
import z from 'zod';
import { Button } from '../../../shared/components/Button/Button';
import { ButtonVariant } from '../../../shared/components/Button/types';
import { Checkbox } from '../../../shared/components/Checkbox/Checkbox';
import { Controls } from '../../../shared/components/Controls/Controls';
import { FullPageTitle } from '../../../shared/components/FullPageTitle/FullPageTitle';
import { InfoBanner } from '../../../shared/components/InfoBanner/InfoBanner';
import { SizedBox } from '../../../shared/components/SizedBox/SizedBox';
import { useAppForm } from '../../../shared/form';
import { formChangeLogic } from '../../../shared/formLogic';
import { FullPage } from '../../../shared/layouts/FullPage/FullPage';
import { Snackbar } from '../../../shared/providers/snackbar/snackbar';
import {
  enrollmentAddInstance,
  enrollmentCreateDevice,
} from '../../../shared/rust-api/enrollment';
import type { AddInstanceResult } from '../../../shared/rust-api/types';
import { ThemeSpacing } from '../../../shared/types';
import { isPresent } from '../../../shared/utils/isPresent';
import { useEnrollmentStore } from '../EnrollmentPage/hooks/useEnrollmentStore';
import { fido2HostToConfirm } from './utils/fido2Host';
import { getAddInstanceFailure } from './utils/getAddInstanceFailure';

const formSchema = z.object({
  token: z.string().min(1, 'Required'),
  url: z.string().min(1, 'Required'),
  name: z.string().min(1, 'Required'),
});

type FormFields = z.infer<typeof formSchema>;

export const AddInstancePage = () => {
  const navigate = useNavigate();
  const { deviceName } = useLoaderData({ from: '/full/_default/add/instance' });
  const searchValues = useSearch({ from: '/full/_default/add/instance' });

  const hasInitialValues = isPresent(searchValues.token) && isPresent(searchValues.url);
  const [confirmed, setConfirmed] = useState(false);
  // Enrollment started, waiting for the user to decide about the instance's security key host.
  const [pendingRp, setPendingRp] = useState<{
    result: AddInstanceResult;
    host: string;
    url: string;
    token: string;
  } | null>(null);
  const [rpConfirmed, setRpConfirmed] = useState(false);

  const targetOrigin = useMemo(() => {
    if (!searchValues.url) return '';
    try {
      return new URL(searchValues.url).origin;
    } catch {
      return searchValues.url;
    }
  }, [searchValues.url]);

  useEffect(() => {
    setConfirmed(false);
  }, [searchValues.url, searchValues.token]);

  const defaultValues = useMemo((): FormFields => {
    return {
      token: searchValues.token ?? '',
      url: searchValues.url ?? '',
      name: deviceName,
    };
  }, [searchValues, deviceName]);

  const form = useAppForm({
    defaultValues,
    validationLogic: formChangeLogic,
    validators: {
      onSubmit: formSchema,
      onChange: formSchema,
    },
    onSubmit: async ({ value, formApi }) => {
      if (hasInitialValues && !confirmed) {
        return;
      }
      let result: AddInstanceResult;
      let confirmedRpHost: string | undefined;
      if (pendingRp && pendingRp.url === value.url && pendingRp.token === value.token) {
        result = pendingRp.result;
        confirmedRpHost = rpConfirmed ? pendingRp.host : undefined;
      } else {
        result = await enrollmentAddInstance(value);
        const rpHost =
          !(result.error ?? result.errorKind) && result.session_id && result.startResponse
            ? fido2HostToConfirm(value.url, result.startResponse.instance.url)
            : null;
        if (rpHost) {
          // Security keys are bound to the exact host; let the user decide about Core's host.
          setPendingRp({ result, host: rpHost, url: value.url, token: value.token });
          setRpConfirmed(false);
          return;
        }
      }
      if (result.error ?? result.errorKind) {
        void error(
          `Failed to add instance (${result.errorKind ?? 'unknown'}): ${result.error ?? ''}`,
        );
        const failure = getAddInstanceFailure(result, hasInitialValues);
        if (failure.kind === 'field') {
          formApi.setErrorMap({
            onSubmit: { fields: { [failure.field]: failure.message } },
          });
        } else {
          Snackbar.error(failure.message);
        }
        return;
      }

      const { session_id, startResponse } = result;
      if (session_id) {
        const created = await enrollmentCreateDevice(
          session_id,
          value.name.trim(),
          confirmedRpHost,
        );
        if (created.error) {
          void error(`Failed to create device: ${created.error}`);
          Snackbar.error('Failed to create device, contact administrator.');
          return;
        }
      }

      if (session_id && startResponse && !startResponse.user.enrolled) {
        useEnrollmentStore.getState().start(startResponse, session_id, undefined);
        navigate({ to: '/full/enrollment', replace: true });
        return;
      }
      navigate({ to: '/full/overview', replace: true });
    },
  });

  return (
    <FullPage id="add-instance-view" hideScrollContainer withControls>
      <FullPageTitle title="Add instance" />
      <p className="page-description">{`To add an instance, provide the instance URL along with a valid provisioning token. These credentials are issued by your administrator and are required to initiate the setup.`}</p>
      <form
        onSubmit={(e) => {
          e.stopPropagation();
          e.preventDefault();
          form.handleSubmit();
        }}
      >
        <form.AppForm>
          {!hasInitialValues && (
            <Fragment>
              <form.AppField name="url">
                {(field) => <field.FormInput label="URL" required />}
              </form.AppField>
              <SizedBox height={ThemeSpacing.Xl} />
              <form.AppField name="token">
                {(field) => <field.FormInput label="Token" required />}
              </form.AppField>
              <SizedBox height={ThemeSpacing.Xl} />
            </Fragment>
          )}
          <form.AppField name="name">
            {(field) => <field.FormInput required label="Device name" />}
          </form.AppField>
          {hasInitialValues && (
            <Fragment>
              <SizedBox height={ThemeSpacing.Xl} />
              <InfoBanner
                message={`You are about to enroll this device with server ${targetOrigin}. Only continue if you trust this server and expected this enrollment link.`}
              />
              <SizedBox height={ThemeSpacing.Md} />
              <Checkbox
                active={confirmed}
                text={`I confirm I want to enroll this device with ${targetOrigin}`}
                onClick={() => setConfirmed((prev) => !prev)}
              />
            </Fragment>
          )}
          {pendingRp && (
            <Fragment>
              <SizedBox height={ThemeSpacing.Xl} />
              <InfoBanner
                message={`This server signs you in with security keys on ${pendingRp.host}, not on the server address you entered. Allow security keys for ${pendingRp.host} only if you trust it; otherwise security keys will not be used for this instance.`}
              />
              <SizedBox height={ThemeSpacing.Md} />
              <Checkbox
                active={rpConfirmed}
                text={`Allow security keys for ${pendingRp.host}`}
                onClick={() => setRpConfirmed((prev) => !prev)}
              />
            </Fragment>
          )}
          <Controls>
            <Button
              text="Back"
              variant={ButtonVariant.Secondary}
              onClick={() => {
                navigate({ to: '/full/add' });
              }}
            />
            <div className="right">
              <form.Subscribe selector={(s) => s.isSubmitting}>
                {(isSubmitting) => (
                  <Button
                    text={pendingRp ? 'Continue' : 'Add Instance'}
                    disabled={hasInitialValues && !confirmed}
                    loading={isSubmitting}
                    variant={ButtonVariant.Primary}
                    onClick={() => {
                      form.handleSubmit();
                    }}
                  />
                )}
              </form.Subscribe>
            </div>
          </Controls>
        </form.AppForm>
      </form>
    </FullPage>
  );
};
