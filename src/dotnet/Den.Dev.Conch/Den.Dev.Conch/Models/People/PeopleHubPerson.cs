// <copyright file="PeopleHubPerson.cs" company="Den Delimarsky">
// Developed by Den Delimarsky.
// Den Delimarsky licenses this file to you under the MIT license.
// See the LICENSE file in the project root for more information.
// </copyright>

using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Den.Dev.Conch.Models.People
{
    /// <summary>
    /// Represents a single Xbox Live user entry returned by the PeopleHub search endpoint.
    /// </summary>
    public class PeopleHubPerson
    {
        /// <summary>
        /// Gets or sets the Xbox Live user identifier (XUID).
        /// </summary>
        [JsonPropertyName("xuid")]
        public string? Xuid { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the user is marked as a favorite by the caller.
        /// </summary>
        [JsonPropertyName("isFavorite")]
        public bool IsFavorite { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether this user is following the caller.
        /// </summary>
        [JsonPropertyName("isFollowingCaller")]
        public bool IsFollowingCaller { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether this user is followed by the caller.
        /// </summary>
        [JsonPropertyName("isFollowedByCaller")]
        public bool IsFollowedByCaller { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the user's identity is shared with the caller.
        /// </summary>
        [JsonPropertyName("isIdentityShared")]
        public bool IsIdentityShared { get; set; }

        /// <summary>
        /// Gets or sets the UTC timestamp at which the user was added to the caller's friends list.
        /// </summary>
        [JsonPropertyName("addedDateTimeUtc")]
        public DateTime? AddedDateTimeUtc { get; set; }

        /// <summary>
        /// Gets or sets the user-configured display name.
        /// </summary>
        [JsonPropertyName("displayName")]
        public string? DisplayName { get; set; }

        /// <summary>
        /// Gets or sets the real name associated with the user, if shared.
        /// </summary>
        [JsonPropertyName("realName")]
        public string? RealName { get; set; }

        /// <summary>
        /// Gets or sets the raw URL to the user's display picture.
        /// </summary>
        [JsonPropertyName("displayPicRaw")]
        public string? DisplayPicRaw { get; set; }

        /// <summary>
        /// Gets or sets the flag indicating whether the user is displayed as an avatar.
        /// </summary>
        [JsonPropertyName("showUserAsAvatar")]
        public string? ShowUserAsAvatar { get; set; }

        /// <summary>
        /// Gets or sets the legacy gamertag for the user.
        /// </summary>
        [JsonPropertyName("gamertag")]
        public string? Gamertag { get; set; }

        /// <summary>
        /// Gets or sets the user's current gamerscore as a string.
        /// </summary>
        [JsonPropertyName("gamerScore")]
        public string? GamerScore { get; set; }

        /// <summary>
        /// Gets or sets the modern gamertag (without the numeric suffix).
        /// </summary>
        [JsonPropertyName("modernGamertag")]
        public string? ModernGamertag { get; set; }

        /// <summary>
        /// Gets or sets the numeric suffix of the modern gamertag.
        /// </summary>
        [JsonPropertyName("modernGamertagSuffix")]
        public string? ModernGamertagSuffix { get; set; }

        /// <summary>
        /// Gets or sets the unique modern gamertag (base name and suffix combined).
        /// </summary>
        [JsonPropertyName("uniqueModernGamertag")]
        public string? UniqueModernGamertag { get; set; }

        /// <summary>
        /// Gets or sets the Xbox One reputation tier for the user.
        /// </summary>
        [JsonPropertyName("xboxOneRep")]
        public string? XboxOneRep { get; set; }

        /// <summary>
        /// Gets or sets the user's current presence state.
        /// </summary>
        [JsonPropertyName("presenceState")]
        public string? PresenceState { get; set; }

        /// <summary>
        /// Gets or sets the human-readable presence text describing the user's current activity.
        /// </summary>
        [JsonPropertyName("presenceText")]
        public string? PresenceText { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the user is currently broadcasting.
        /// </summary>
        [JsonPropertyName("isBroadcasting")]
        public bool IsBroadcasting { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the user is cloaked (hidden).
        /// </summary>
        [JsonPropertyName("isCloaked")]
        public bool? IsCloaked { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the user is quarantined.
        /// </summary>
        [JsonPropertyName("isQuarantined")]
        public bool IsQuarantined { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the user's display picture is a legacy Xbox 360 gamerpic.
        /// </summary>
        [JsonPropertyName("isXbox360Gamerpic")]
        public bool IsXbox360Gamerpic { get; set; }

        /// <summary>
        /// Gets or sets the UTC timestamp at which the user was last seen.
        /// </summary>
        [JsonPropertyName("lastSeenDateTimeUtc")]
        public DateTime? LastSeenDateTimeUtc { get; set; }

        /// <summary>
        /// Gets or sets the user's preferred color theme.
        /// </summary>
        [JsonPropertyName("preferredColor")]
        public PeopleHubPreferredColor? PreferredColor { get; set; }

        /// <summary>
        /// Gets or sets the detailed profile information for the user.
        /// </summary>
        [JsonPropertyName("detail")]
        public PeopleHubPersonDetail? Detail { get; set; }

        /// <summary>
        /// Gets or sets the color theme identifier for the user's profile.
        /// </summary>
        [JsonPropertyName("colorTheme")]
        public string? ColorTheme { get; set; }

        /// <summary>
        /// Gets or sets the user's preferred flag identifier.
        /// </summary>
        [JsonPropertyName("preferredFlag")]
        public string? PreferredFlag { get; set; }

        /// <summary>
        /// Gets or sets the list of preferred platforms for the user.
        /// </summary>
        [JsonPropertyName("preferredPlatforms")]
        public List<string>? PreferredPlatforms { get; set; }
    }
}
