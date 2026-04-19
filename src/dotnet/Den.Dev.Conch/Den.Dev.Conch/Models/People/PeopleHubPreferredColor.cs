// <copyright file="PeopleHubPreferredColor.cs" company="Den Delimarsky">
// Developed by Den Delimarsky.
// Den Delimarsky licenses this file to you under the MIT license.
// See the LICENSE file in the project root for more information.
// </copyright>

using System.Text.Json.Serialization;

namespace Den.Dev.Conch.Models.People
{
    /// <summary>
    /// Represents the preferred color theme for an Xbox Live user as returned by the PeopleHub service.
    /// </summary>
    public class PeopleHubPreferredColor
    {
        /// <summary>
        /// Gets or sets the primary color hex value (without the leading '#').
        /// </summary>
        [JsonPropertyName("primaryColor")]
        public string? PrimaryColor { get; set; }

        /// <summary>
        /// Gets or sets the secondary color hex value (without the leading '#').
        /// </summary>
        [JsonPropertyName("secondaryColor")]
        public string? SecondaryColor { get; set; }

        /// <summary>
        /// Gets or sets the tertiary color hex value (without the leading '#').
        /// </summary>
        [JsonPropertyName("tertiaryColor")]
        public string? TertiaryColor { get; set; }
    }
}
