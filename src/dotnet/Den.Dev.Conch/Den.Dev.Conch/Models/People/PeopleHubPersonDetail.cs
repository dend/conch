// <copyright file="PeopleHubPersonDetail.cs" company="Den Delimarsky">
// Developed by Den Delimarsky.
// Den Delimarsky licenses this file to you under the MIT license.
// See the LICENSE file in the project root for more information.
// </copyright>

using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Den.Dev.Conch.Models.People
{
    /// <summary>
    /// Detailed profile information for an Xbox Live user returned by the PeopleHub service.
    /// </summary>
    public class PeopleHubPersonDetail
    {
        /// <summary>
        /// Gets or sets the Xbox Live account tier (e.g. "Gold", "Silver").
        /// </summary>
        [JsonPropertyName("accountTier")]
        public string? AccountTier { get; set; }

        /// <summary>
        /// Gets or sets the user-provided biography text.
        /// </summary>
        [JsonPropertyName("bio")]
        public string? Bio { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the account is a verified account.
        /// </summary>
        [JsonPropertyName("isVerified")]
        public bool IsVerified { get; set; }

        /// <summary>
        /// Gets or sets the user-provided location string.
        /// </summary>
        [JsonPropertyName("location")]
        public string? Location { get; set; }

        /// <summary>
        /// Gets or sets the account tenure indicator.
        /// </summary>
        [JsonPropertyName("tenure")]
        public string? Tenure { get; set; }

        /// <summary>
        /// Gets or sets the list of watermark identifiers associated with the account.
        /// </summary>
        [JsonPropertyName("watermarks")]
        public List<string>? Watermarks { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the user has been blocked by the caller.
        /// </summary>
        [JsonPropertyName("blocked")]
        public bool Blocked { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the user has been muted by the caller.
        /// </summary>
        [JsonPropertyName("mute")]
        public bool Mute { get; set; }

        /// <summary>
        /// Gets or sets the number of followers for the user.
        /// </summary>
        [JsonPropertyName("followerCount")]
        public int FollowerCount { get; set; }

        /// <summary>
        /// Gets or sets the number of users this user is following.
        /// </summary>
        [JsonPropertyName("followingCount")]
        public int FollowingCount { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether the user has an active Xbox Game Pass subscription.
        /// </summary>
        [JsonPropertyName("hasGamePass")]
        public bool HasGamePass { get; set; }
    }
}
