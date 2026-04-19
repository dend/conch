// <copyright file="PeopleHubSearchResponse.cs" company="Den Delimarsky">
// Developed by Den Delimarsky.
// Den Delimarsky licenses this file to you under the MIT license.
// See the LICENSE file in the project root for more information.
// </copyright>

using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Den.Dev.Conch.Models.People
{
    /// <summary>
    /// Represents the response returned by the Xbox Live PeopleHub people search endpoint.
    /// </summary>
    public class PeopleHubSearchResponse
    {
        /// <summary>
        /// Gets or sets the list of people matching the search query.
        /// </summary>
        [JsonPropertyName("people")]
        public List<PeopleHubPerson>? People { get; set; }

        /// <summary>
        /// Gets or sets the raw recommendation summary payload, when present.
        /// </summary>
        [JsonPropertyName("recommendationSummary")]
        public JsonElement? RecommendationSummary { get; set; }

        /// <summary>
        /// Gets or sets the raw friend finder state payload, when present.
        /// </summary>
        [JsonPropertyName("friendFinderState")]
        public JsonElement? FriendFinderState { get; set; }

        /// <summary>
        /// Gets or sets the raw account link details payload, when present.
        /// </summary>
        [JsonPropertyName("accountLinkDetails")]
        public JsonElement? AccountLinkDetails { get; set; }
    }
}
