/**
 * Preferred color theme for an Xbox Live profile.
 *
 * Field names match the PeopleHub wire format (camelCase).
 */
export interface PeopleHubPreferredColor {
  /**
   * Primary color as a six-character hex string (no leading '#').
   */
  primaryColor?: string;

  /**
   * Secondary color as a six-character hex string (no leading '#').
   */
  secondaryColor?: string;

  /**
   * Tertiary color as a six-character hex string (no leading '#').
   */
  tertiaryColor?: string;
}

/**
 * Additional profile detail returned by the PeopleHub "detail" decoration.
 *
 * Field names match the PeopleHub wire format (camelCase).
 */
export interface PeopleHubPersonDetail {
  /**
   * Account tier (e.g. 'Gold', 'Silver').
   */
  accountTier?: string;

  /**
   * Profile bio text, or null if unset.
   */
  bio?: string | null;

  /**
   * Whether the account is verified.
   */
  isVerified?: boolean;

  /**
   * Profile-declared location, or null if unset.
   */
  location?: string | null;

  /**
   * Tenure string (e.g. years on Xbox Live), or null if unset.
   */
  tenure?: string | null;

  /**
   * Watermark badge identifiers associated with the profile.
   */
  watermarks?: string[];

  /**
   * Whether the caller has blocked this user.
   */
  blocked?: boolean;

  /**
   * Whether the caller has muted this user.
   */
  mute?: boolean;

  /**
   * Number of followers.
   */
  followerCount?: number;

  /**
   * Number of accounts this user follows.
   */
  followingCount?: number;

  /**
   * Whether the user has an active Game Pass subscription.
   */
  hasGamePass?: boolean;
}

/**
 * A single person record returned by the PeopleHub search endpoint.
 *
 * Field names match the PeopleHub wire format (camelCase).
 */
export interface PeopleHubPerson {
  /**
   * Xbox User Identifier (XUID).
   */
  xuid?: string;

  /**
   * Whether the user is marked as a favorite by the caller.
   */
  isFavorite?: boolean;

  /**
   * Whether the user is following the caller.
   */
  isFollowingCaller?: boolean;

  /**
   * Whether the caller follows this user.
   */
  isFollowedByCaller?: boolean;

  /**
   * Whether identity sharing is enabled between caller and user.
   */
  isIdentityShared?: boolean;

  /**
   * Timestamp (ISO-8601 UTC) when the user was added to the caller's list, or null.
   */
  addedDateTimeUtc?: string | null;

  /**
   * Display name, or null if unset.
   */
  displayName?: string | null;

  /**
   * Real name of the user. Typically an empty string if not shared.
   */
  realName?: string;

  /**
   * URL to the user's raw gamerpic.
   */
  displayPicRaw?: string;

  /**
   * Whether the user is shown as an avatar. Stringly-typed '0' or '1'.
   */
  showUserAsAvatar?: string;

  /**
   * Classic (legacy) gamertag.
   */
  gamertag?: string;

  /**
   * Gamerscore as a numeric string.
   */
  gamerScore?: string;

  /**
   * Modern gamertag (base name without suffix).
   */
  modernGamertag?: string;

  /**
   * Modern gamertag numeric suffix (empty string if none).
   */
  modernGamertagSuffix?: string;

  /**
   * Unique modern gamertag (base + '#' + suffix when suffix is set).
   */
  uniqueModernGamertag?: string;

  /**
   * Xbox One reputation bucket (e.g. 'GoodPlayer').
   */
  xboxOneRep?: string;

  /**
   * Presence state, or null if unavailable.
   */
  presenceState?: string | null;

  /**
   * Presence text, or null if unavailable.
   */
  presenceText?: string | null;

  /**
   * Whether the user is currently broadcasting.
   */
  isBroadcasting?: boolean;

  /**
   * Whether the user is cloaked (hiding presence), or null if unknown.
   */
  isCloaked?: boolean | null;

  /**
   * Whether the user is quarantined.
   */
  isQuarantined?: boolean;

  /**
   * Whether the user's gamerpic is a legacy Xbox 360 gamerpic.
   */
  isXbox360Gamerpic?: boolean;

  /**
   * Timestamp (ISO-8601 UTC) when the user was last seen, or null.
   */
  lastSeenDateTimeUtc?: string | null;

  /**
   * Preferred color theme.
   */
  preferredColor?: PeopleHubPreferredColor;

  /**
   * Detail decoration data.
   */
  detail?: PeopleHubPersonDetail;

  /**
   * Profile color theme identifier (e.g. 'unity').
   */
  colorTheme?: string;

  /**
   * Preferred flag (country/region code), or empty string.
   */
  preferredFlag?: string;

  /**
   * Preferred gaming platforms.
   */
  preferredPlatforms?: string[];
}

/**
 * Response from the PeopleHub search endpoint.
 *
 * Field names match the PeopleHub wire format (camelCase).
 */
export interface PeopleHubSearchResponse {
  /**
   * Matching people. Empty array if no results.
   */
  people?: PeopleHubPerson[];

  /**
   * Recommendation summary payload (shape not modeled here).
   */
  recommendationSummary?: unknown;

  /**
   * Friend finder state payload (shape not modeled here).
   */
  friendFinderState?: unknown;

  /**
   * Account link details payload (shape not modeled here).
   */
  accountLinkDetails?: unknown;
}
