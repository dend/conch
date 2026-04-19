import { XboxEndpoints } from '../endpoints/xbox-endpoints.js';
import { CONTRACT_VERSION_V3 } from '../util/xbox-auth-constants.js';
import type { PeopleHubSearchResponse } from '../models/people/peoplehub-responses.js';

/**
 * Options for creating a PeopleHubClient.
 */
export interface PeopleHubClientOptions {
  /**
   * Custom fetch function. Defaults to global fetch.
   */
  fetch?: typeof globalThis.fetch;
}

/**
 * Xbox Live PeopleHub client.
 *
 * Provides data API calls against the PeopleHub service, such as resolving
 * a gamertag to one or more matching users (including their XUID).
 *
 * Requires a pre-formatted XBL3.0 authorization header value, which can be
 * built via {@link XboxAuthenticationClient.getXboxLiveV3Token}.
 *
 * @example
 * ```typescript
 * const auth = new XboxAuthenticationClient();
 * // ... obtain userTicket and xstsTicket via the auth flow ...
 * const xblToken = auth.getXboxLiveV3Token(
 *   userTicket.DisplayClaims!.xui![0].uhs!,
 *   xstsTicket.Token!
 * );
 *
 * const people = new PeopleHubClient();
 * const result = await people.search('SomeGamertag', xblToken);
 * const xuid = result?.people?.[0]?.xuid;
 * ```
 */
export class PeopleHubClient {
  private readonly fetchFn: typeof globalThis.fetch;

  /**
   * Creates a new PeopleHub client.
   * @param options - Configuration options.
   */
  constructor(options: PeopleHubClientOptions = {}) {
    this.fetchFn = options.fetch ?? globalThis.fetch;
  }

  /**
   * Searches PeopleHub for users matching a gamertag.
   *
   * @param gamertag - The gamertag (classic or modern) to search for.
   * @param xblToken - A pre-formatted XBL3.0 authorization header value
   *   (e.g. 'XBL3.0 x=userHash;xstsToken').
   * @param options - Optional request options.
   * @param options.maxItems - Maximum number of matches to return. Defaults to 25.
   * @param options.acceptLanguage - Value for the Accept-Language header. Defaults to 'en-us'.
   * @param options.signal - Optional AbortSignal for cancellation.
   * @returns The PeopleHub search response, or null on non-2xx response.
   */
  async search(
    gamertag: string,
    xblToken: string,
    options: { maxItems?: number; acceptLanguage?: string; signal?: AbortSignal } = {}
  ): Promise<PeopleHubSearchResponse | null> {
    const { maxItems = 25, acceptLanguage = 'en-us', signal } = options;

    const url = new URL(XboxEndpoints.XboxLivePeopleHubSearch);
    url.searchParams.set('q', gamertag);
    url.searchParams.set('maxItems', String(maxItems));

    const response = await this.fetchFn(url, {
      method: 'GET',
      headers: {
        'x-xbl-contract-version': CONTRACT_VERSION_V3,
        Authorization: xblToken,
        'Accept-Language': acceptLanguage,
        Accept: 'application/json',
      },
      signal,
    });

    if (!response.ok) {
      return null;
    }

    return (await response.json()) as PeopleHubSearchResponse;
  }
}
